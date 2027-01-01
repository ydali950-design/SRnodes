#!/usr/bin/env python3
"""Exercise the real download script with a local curl fixture, on isolated Linux only."""
import argparse
import errno
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import pty
import re
import select
import secrets
import signal
import shutil
import stat
import subprocess
import sys
import tarfile
import termios
import time


CACHE = Path("/root/srnodes-releases")
ARCHIVE = "jz-node-linux-amd64.tar.gz"
MANAGER_COMMAND = Path("/usr/local/bin/SR")
MANAGER_ROOT = Path("/usr/local/lib/srnodes-manager")
FILES = ("jz-node", "ca-certificates.crt", "SHA256SUMS", "install.sh",
         "configured-install.sh", "Dockerfile", ".dockerignore", "README.md", "BUILD.md")
KEY_PROMPT = "请输入 API 密钥（输入可见）："
INPUT_PROMPTS = ("请输入站点 HTTPS 地址：", KEY_PROMPT, "请输入节点 ID：",
                 "请输入节点 ID 列表", "是否开始添加节点？[Y/n]（回车执行）：")


class Failure(Exception):
    pass


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise Failure("arguments")


def require(value, code):
    if not value:
        raise Failure(code)


def identity(path):
    item = path.lstat()
    return item.st_dev, item.st_ino


def safe(path, directory=False):
    require(path.is_absolute() and ".." not in path.parts, "absolute_safe_path_required")
    require(not any(c in str(path) for c in "\n\r\t"), "path_controls")
    for ancestor in reversed((path.parent, *path.parent.parents)):
        item = ancestor.lstat()
        require(stat.S_ISDIR(item.st_mode) and item.st_uid == 0 and not item.st_mode & 0o022,
                "unsafe_ancestor")
    item = path.lstat()
    require((stat.S_ISDIR(item.st_mode) if directory else stat.S_ISREG(item.st_mode))
            and item.st_uid == 0 and not item.st_mode & 0o022, "unsafe_input")


class Probe:
    def check(self, name, condition=True, **evidence):
        require(condition, name)


CURL_FIXTURE = r'''
gh() {
    builtin printf '%s\n' gh_called > "$SRNODES_TEST_GH_CALL"
    return 89
}
flock() {
    if [[ ${SRNODES_TEST_UPDATE_REGISTER_FAIL-} == 1 && $# == 2 && $1 == -n &&
          $(readlink -- "/proc/$BASHPID/fd/$2") == /usr/local/lib/srnodes-manager/register.lock ]]; then
        return 1
    fi
    if [[ ${SRNODES_TEST_REGISTER_WAIT-} == 1 && $# == 2 && $1 == -n &&
          $(readlink -- "/proc/$BASHPID/fd/$2") == /usr/local/lib/srnodes-manager/register.lock ]]; then
        builtin printf '%s\n' synthetic_registration_waiting >&3
        sleep 1
    fi
    command flock "$@"
}
mv() {
    command mv "$@" || return $?
    if [[ ${SRNODES_TEST_UPDATE_REGISTER_HOLD-} == 1 && $# == 4 &&
          $1 == -Tf && $2 == -- && $4 == /usr/local/bin/SR ]]; then
        # Pause after publication without replacing the real registration traps.
        python3 "$SRNODES_TEST_RECORDER" --register-probe "$BASHPID" 2>&3
        builtin printf '%s\n' unexpected > "${SRNODES_TEST_UPDATE_PROBE%.json}.continued"
    fi
}
curl() {
    local argument limit destination url file duration api=0
    local -a expected=(--disable --fail --silent --show-error --location
        --proto '=https' --proto-redir '=https' --disallow-username-in-url
        --max-redirs 5 --connect-timeout 15 --max-time)
    for argument in "${expected[@]}"; do
        [[ $# -gt 0 && $1 == "$argument" ]] || return 81
        shift
    done
    [[ $# -ge 7 && $2 == --max-filesize ]] || return 82
    duration=$1
    shift 2
    limit=$1
    shift
    if [[ ${1-} == --header ]]; then
        [[ ${2-} == 'Accept: application/vnd.github.raw+json' ]] || return 88
        api=1
        shift 2
    fi
    [[ $# == 4 && $1 == --output && $3 == --url ]] || return 82
    destination=$2
    url=$4
    if [[ $duration == 60 ]]; then
        [[ $limit == 131072 && $destination == "/root/srnodes-releases/release-$SRNODES_TEST_VERSION."*"/manage.sh" ]] || return 87
        if [[ $api == 0 ]]; then
            [[ $url == "https://raw.githubusercontent.com/ydali950-design/SRnodes/$SRNODES_TEST_MANAGER_COMMIT/deploy/nodes/rust-deploy/manage.sh" ]] || return 83
            file=manager_raw
        else
            [[ $url == "https://api.github.com/repos/ydali950-design/SRnodes/contents/deploy/nodes/rust-deploy/manage.sh?ref=$SRNODES_TEST_MANAGER_COMMIT" ]] || return 83
            file=manager_api
        fi
        builtin printf '%s\n' "$file" >> "$SRNODES_TEST_DOWNLOADS"
        if [[ $SRNODES_TEST_FAILURE == manager_download || ( $SRNODES_TEST_FAILURE == manager_fallback && $api == 0 ) ]]; then
            builtin printf '%s\n' 'partial failed download' > "$destination"
            return 22
        fi
        if [[ $SRNODES_TEST_FAILURE == manager_checksum ]]; then
            builtin printf '%s\n' 'untrusted manager content' > "$destination"
        else
            cp -- "$SRNODES_TEST_MANAGER" "$destination"
        fi
        return 0
    fi
    [[ $duration == 180 && $api == 0 ]] || return 87
    case $url in
        "https://github.com/ydali950-design/SRnodes/releases/download/$SRNODES_TEST_VERSION/jz-node-linux-amd64.tar.gz")
            file=jz-node-linux-amd64.tar.gz ;;
        "https://github.com/ydali950-design/SRnodes/releases/download/$SRNODES_TEST_VERSION/jz-node-linux-amd64.tar.gz.sha256")
            file=jz-node-linux-amd64.tar.gz.sha256 ;;
        *) return 83 ;;
    esac
    if [[ $file == *.sha256 ]]; then
        [[ $limit == 256 ]] || return 87
    else
        [[ $limit == 134217728 ]] || return 87
    fi
    [[ $destination == "/root/srnodes-releases/release-$SRNODES_TEST_VERSION."*"/$file" ]] || return 84
    builtin printf '%s\n' "$file" >> "$SRNODES_TEST_DOWNLOADS"
    [[ ${SRNODES_TEST_FAILURE-} != download ]] || return 85
    if [[ ${SRNODES_TEST_FAILURE-} == checksum_download && $file == *.sha256 ]]; then return 86; fi
    if [[ $file == *.sha256 ]]; then
        cp -- "$SRNODES_TEST_ARCHIVE.sha256" "$destination"
    else
        cp -- "$SRNODES_TEST_ARCHIVE" "$destination"
    fi
}
export -f curl gh flock mv
exec /bin/bash "$@"
'''

INSTALLER = b'''#!/bin/bash
set +x
set -eu
if [[ $# == 1 && $1 == --supports-update-existing ]]; then
    [[ ${SRNODES_TEST_FAILURE-} != unsupported_update ]] || exit 1
    if [[ ${SRNODES_TEST_UPDATE_CAPABILITY_HOLD-} == 1 ]]; then
        exec python3 "$SRNODES_TEST_RECORDER" --capability-probe
    fi
    printf '%s\\n' srnodes-update-existing-v1
    if [[ ${SRNODES_TEST_FAILURE-} == malformed_capability ]]; then printf '\\n'; fi
    exit 0
fi
exec python3 "$SRNODES_TEST_RECORDER" "$@"
'''

RECORDER = '''import fcntl,hashlib,json,os,pathlib,signal,sys,time
def process_identity(pid):
    fields=(pathlib.Path('/proc')/str(pid)/'stat').read_text().split(') ',1)[1].split()
    return {'pid':pid,'starttime':fields[19]}
if sys.argv[1:]==['--capability-probe']:
    probe=pathlib.Path(os.environ['SRNODES_TEST_UPDATE_PROBE'])
    probe.write_text(json.dumps(process_identity(os.getpid())))
    def cancelled(*_):
        probe.with_suffix('.cancelled').write_text('capability-stopped')
        print('synthetic_capability_cancelled',file=sys.stderr,flush=True)
        sys.exit(143)
    signal.signal(signal.SIGTERM,cancelled)
    signal.signal(signal.SIGINT,cancelled)
    print('synthetic_capability_waiting',file=sys.stderr,flush=True)
    time.sleep(10)
    probe.with_suffix('.continued').write_text('unexpected')
    sys.exit(0)
if len(sys.argv)==3 and sys.argv[1]=='--register-probe':
    probe=pathlib.Path(os.environ['SRNODES_TEST_UPDATE_PROBE'])
    identity=process_identity(int(sys.argv[2]))
    identity['helper']=process_identity(os.getpid())
    probe.write_text(json.dumps(identity))
    print('synthetic_update_registration_waiting',file=sys.stderr,flush=True)
    time.sleep(1)
    sys.exit(0)
data=sys.stdin.buffer.read()
lines=data.splitlines()
key=lines[1] if len(lines)>1 else b''
record={'args':sys.argv[1:],'stdin_sha256':hashlib.sha256(data).hexdigest(),
        'credential_in_environment':bool(key) and any(key in value.encode() for value in os.environ.values()),
        'credential_in_arguments':bool(key) and any(key in value.encode() for value in sys.argv)}
target=pathlib.Path(os.environ['SRNODES_TEST_RESULT'])
if '--update-existing' in sys.argv:
    assert len(sys.argv)==6 and sys.argv[2]=='--node-id' and sys.argv[4]=='--update-existing'
    node=sys.argv[3]
    lock=open('/etc/jznode-rust/deploy.lock','a')
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    managed=pathlib.Path('/etc/jznode-rust')/node/'managed'
    assert hashlib.sha256(managed.read_bytes()).hexdigest()==sys.argv[5]
    assert managed.read_text().splitlines()[3]==sys.argv[1]
    record['node']=node
    with target.open('a') as stream:
        stream.write(json.dumps(record)+'\\n')
    if os.environ.get('SRNODES_TEST_UPDATE_HOLD')==node:
        process=pathlib.Path('/proc/self/stat').read_text().split(') ',1)[1].split()
        probe=pathlib.Path(os.environ['SRNODES_TEST_UPDATE_PROBE'])
        probe.write_text(json.dumps({'pid':os.getpid(),'starttime':process[19]}))
        def cancelled(*_):
            probe.with_suffix('.cancelled').write_text('rollback-completed')
            print('synthetic_update_cancelled',file=sys.stderr,flush=True)
            sys.exit(143)
        signal.signal(signal.SIGTERM,cancelled)
        signal.signal(signal.SIGINT,cancelled)
        print('synthetic_update_waiting',file=sys.stderr,flush=True)
        time.sleep(10)
        probe.with_suffix('.continued').write_text('unexpected')
    code=json.loads(os.environ.get('SRNODES_TEST_UPDATE_EXITS','{}')).get(node,0)
elif '--create-only' in sys.argv:
    node=lines[2].decode()
    record['node']=node
    with target.open('a') as stream:
        stream.write(json.dumps(record)+'\\n')
    if os.environ.get('SRNODES_TEST_BATCH_HOLD')==node:
        signal.signal(signal.SIGINT,lambda *_:sys.exit(130))
        signal.signal(signal.SIGTERM,lambda *_:sys.exit(143))
        print('synthetic_installer_waiting',file=sys.stderr,flush=True)
        time.sleep(1)
    code=json.loads(os.environ.get('SRNODES_TEST_BATCH_EXITS','{}')).get(node,0)
else:
    target.write_text(json.dumps(record))
    code=int(os.environ.get('SRNODES_TEST_SINGLE_EXIT','0'))
print('synthetic_installer_reached',file=sys.stderr)
sys.exit(code)
'''


def terminal_state(fd):
    attributes = termios.tcgetattr(fd)
    attributes[6] = [value[0] if isinstance(value, bytes) else value for value in attributes[6]]
    return attributes


def save_redacted_transcript(folder, transcript, secret_values):
    redacted = transcript
    region = credential_input_region(redacted)
    if region is not None:
        start, end = region
        # Line editing may echo fragments and redraw the value. Redact the
        # complete input field, not only the final literal credential.
        redacted = redacted[:start] + b"[REDACTED_SECRET_INPUT]" + redacted[end:]
    for value in sorted(set(secret_values), key=len, reverse=True):
        if value:
            redacted = redacted.replace(value, b"[REDACTED_SECRET]")
    (folder / "transcript.redacted.txt").write_bytes(redacted)


def credential_input_region(transcript):
    prompts = [value.encode() for value in (KEY_PROMPT, "请输入固定 API 密钥（输入可见）：")]
    positions = [(transcript.index(prompt), prompt) for prompt in prompts if prompt in transcript]
    if not positions:
        return None
    position, prompt = min(positions)
    start = position + len(prompt)
    boundaries = ("请输入节点 ID：", "请输入节点 ID 列表", "输入已取消", "单项输入不得超过",
                  "终端设置恢复失败", "部署中断", "无法恢复终端设置", "固定部署凭据已保存。",
                  "站点地址必须是", "无法创建固定凭据临时目录。", "固定凭据写入失败。",
                  "固定凭据临时文件权限不安全。", "凭据目录权限发生变化。",
                  "凭据文件已存在或发布失败，未覆盖。", "原凭据文件发生变化，未覆盖。",
                  "固定凭据替换失败。", "synthetic_profile_waiting")
    ends = [position for value in boundaries
            if (position := transcript.find(value.encode(), start)) >= 0]
    return start, min(ends) if ends else len(transcript)


def rendered_readline_lines(value):
    """Reconstruct the observed C0 redraws without discarding escape sequences."""
    lines, line, cursor = [], bytearray(), 0
    for byte in value:
        if byte == 13:
            cursor = 0
        elif byte == 10:
            lines.append(bytes(line))
            line, cursor = bytearray(), 0
        elif byte == 8:
            cursor = max(0, cursor - 1)
        else:
            require(byte != 27, "credential_render_unsupported_escape")
            require(32 <= byte <= 126, "credential_render_unsupported_byte")
            if cursor >= len(line):
                line.extend(b" " * (cursor - len(line) + 1))
            line[cursor] = byte
            cursor += 1
    lines.append(bytes(line))
    return lines


def check_credential_output(transcript, entered_secret, entered, secret_values):
    """Check input-only output before checking its visible Readline redraws."""
    field = b""
    if entered:
        region = credential_input_region(transcript)
        require(region is not None, "credential_prompt_present")
        start, end = region
        field = transcript[start:end]
        transcript = transcript[:start] + transcript[end:]
    for value in secret_values:
        require(not value or value not in transcript, "credential_outside_input_echo")
    if entered:
        # Readline can horizontally scroll a long value; its printable suffix
        # is assembled on screen by CR/BS overwrites, not necessarily emitted
        # as contiguous bytes. The installer record checks every input byte.
        printable_parts = re.split(rb"[\x00-\x20\x7f]+", entered_secret)
        visible = max(printable_parts, key=len, default=b"")[-24:]
        require(b"\x1b" not in field, "credential_render_unsupported_escape")
        shown = not visible or visible in field
        if not shown:
            shown = any(visible in line for line in rendered_readline_lines(field))
        require(shown, "credential_input_visible")


def input_ready_position(transcript, label, start=0):
    position = transcript.find(label.encode(), start)
    if position < 0:
        return -1
    # The Chinese label is printed on its own line. Wait for Readline's ASCII
    # prompt, which is emitted only after it takes control of the terminal.
    position = transcript.find(b"> ", position + len(label.encode()))
    return position + 2 if position >= 0 else -1


def interactive_run(command, env, inputs, prompts=None, interrupt=None, raw_input=False,
                    check_terminal=False, evidence=None, initial_echo=True):
    """Use a real TTY; visible credentials are supplied only after their prompt."""
    state_reader, state_writer = os.pipe()
    pid, terminal = pty.fork()
    if pid == 0:
        try:
            os.close(state_reader)
            attributes = termios.tcgetattr(0)
            if initial_echo:
                attributes[3] |= termios.ECHO
            else:
                attributes[3] &= ~termios.ECHO
            if raw_input:
                attributes[3] &= ~termios.ICANON
            termios.tcsetattr(0, termios.TCSANOW, attributes)
            os.write(state_writer, json.dumps(terminal_state(0)).encode())
            os.close(state_writer)
            os.execvpe(command[0], command, env)
        except BaseException:
            os._exit(127)
    transcript = bytearray()
    os.close(state_writer)
    if prompts is None:
        prompts = ("请输入站点 HTTPS 地址：", KEY_PROMPT, "请输入节点 ID：")
    interrupted = False
    sent, status, eof, prompt_offset = 0, None, False, 0
    deadline = time.monotonic() + 45
    try:
        with os.fdopen(state_reader, "r") as state_stream:
            original_terminal = json.load(state_stream)
        while not (eof and status is not None):
            require(time.monotonic() < deadline, "chinese_tty_timeout")
            if not eof and select.select([terminal], [], [], 0.1)[0]:
                try:
                    chunk = os.read(terminal, 65536)
                except OSError as error:
                    if error.errno != errno.EIO:
                        raise
                    chunk = b""
                if not chunk:
                    eof = True
                else:
                    transcript.extend(chunk)
                    require(len(transcript) <= 1024 * 1024, "chinese_tty_output_limit")
                    while sent < len(prompts):
                        position = input_ready_position(transcript, prompts[sent], prompt_offset)
                        if position < 0:
                            break
                        prompt_offset = position
                        os.write(terminal, inputs[sent] + b"\n")
                        sent += 1
                    interrupt_ready = interrupt and (input_ready_position(transcript, interrupt[0]) >= 0
                        if interrupt[0] in INPUT_PROMPTS else interrupt[0].encode() in transcript)
                    if interrupt_ready and not interrupted:
                        if interrupt[1] == "ctrl_c":
                            os.write(terminal, b"\x03")
                        elif interrupt[1] == "eof":
                            os.write(terminal, b"\x04")
                        elif interrupt[1] == "parent_term":
                            os.kill(pid, signal.SIGTERM)
                        else:
                            os.killpg(pid, signal.SIGTERM if interrupt[1] == "term" else signal.SIGINT)
                        interrupted = True
                        # Cancellation must close the helper's TTY descriptors
                        # and return promptly, without a second input event.
                        deadline = min(deadline, time.monotonic() + 5)
            if status is None:
                reaped, value = os.waitpid(pid, os.WNOHANG)
                if reaped:
                    status = value
            if eof and status is None:
                time.sleep(0.02)
        require(sent == len(prompts), "chinese_tty_prompts")
        require(not interrupt or interrupted, "tty_interrupt_reached")
        if check_terminal:
            require(terminal_state(terminal) == original_terminal, "terminal_settings_restored")
        return subprocess.CompletedProcess(command, os.waitstatus_to_exitcode(status), b"", bytes(transcript))
    except BaseException:
        try:
            os.killpg(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        stop_deadline = time.monotonic() + 2
        while status is None and time.monotonic() < stop_deadline:
            reaped, value = os.waitpid(pid, os.WNOHANG)
            if reaped:
                status = value
            else:
                time.sleep(0.02)
        try:
            os.killpg(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        if status is None:
            _, status = os.waitpid(pid, 0)
        raise
    finally:
        if evidence is not None:
            save_redacted_transcript(evidence[0], bytes(transcript), evidence[1])
        os.close(terminal)


def nonterminal_update_run(command, env, marker, folder):
    """Cancel only the parent, without a controlling TTY or its hangup cleanup."""
    process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, env=env, start_new_session=True)
    transcript = bytearray()
    evidence = {'parent_pid': process.pid, 'terminal': False, 'parent_term_sent': False,
                'checked_before_fallback_cleanup': False, 'fallback_signals': []}
    probe_path = folder / 'process.json'
    original = (Path('/proc') / str(process.pid) / 'stat').read_text().split(') ', 1)[1].split()
    parent_identity = {'pid': process.pid, 'starttime': original[19]}

    def process_state(probe):
        path = Path('/proc') / str(probe['pid']) / 'stat'
        try:
            fields = path.read_text().split(') ', 1)[1].split()
        except FileNotFoundError:
            return {'stopped': True}
        return {'stopped': fields[19] != probe['starttime'] or fields[0] == 'Z',
                'pgid': int(fields[2]), 'sid': int(fields[3])}

    def tracked_processes():
        values = [parent_identity]
        if probe_path.exists():
            probe = json.loads(probe_path.read_text())
            values.extend([probe, *([probe['helper']] if 'helper' in probe else [])])
        return values

    def signal_tracked_group(signum):
        # Revalidate recorded PID/starttime and the dedicated session before
        # using its group for failure cleanup. Never count this as cancellation.
        states = [process_state(item) for item in tracked_processes()]
        if any(not item['stopped'] and item['pgid'] == process.pid and item['sid'] == process.pid
               for item in states):
            try:
                os.killpg(process.pid, signum)
                evidence['fallback_signals'].append(signum)
            except ProcessLookupError:
                pass

    try:
        deadline = time.monotonic() + 45
        while marker.encode() not in transcript:
            require(time.monotonic() < deadline, 'nonterminal_update_marker_timeout')
            if select.select([process.stdout], [], [], 0.1)[0]:
                chunk = os.read(process.stdout.fileno(), 65536)
                require(bool(chunk), 'nonterminal_update_marker_missing')
                transcript.extend(chunk)
                require(len(transcript) <= 1024 * 1024, 'nonterminal_update_output_limit')
        require(process.poll() is None, 'nonterminal_update_parent_exited_before_signal')
        os.kill(process.pid, signal.SIGTERM)
        evidence['parent_term_sent'] = True
        try:
            remaining, _ = process.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            raise Failure('nonterminal_update_cancel_timeout')
        transcript.extend(remaining)
        probe = json.loads(probe_path.read_text())
        children = [probe, *([probe['helper']] if 'helper' in probe else [])]
        evidence['exit_code'] = process.returncode
        evidence['children'] = [{**item, **process_state(item)} for item in children]
        evidence['continued'] = probe_path.with_suffix('.continued').exists()
        evidence['checked_before_fallback_cleanup'] = True
        (folder / 'nonterminal-cancellation.json').write_text(json.dumps(evidence, indent=2))
        require(all(item['stopped'] for item in evidence['children']), 'nonterminal_update_child_not_stopped')
        require(not evidence['continued'], 'nonterminal_update_continued_after_cancel')
        return subprocess.CompletedProcess(command, process.returncode, b'', bytes(transcript))
    finally:
        save_redacted_transcript(folder, bytes(transcript), [])
        signal_tracked_group(signal.SIGTERM)
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            pass
        signal_tracked_group(signal.SIGKILL)
        process.wait(timeout=2)
        process.stdout.close()
        (folder / 'nonterminal-cancellation.json').write_text(json.dumps(evidence, indent=2))


def build_archive(path, variant):
    bodies = {name: INSTALLER if name == "install.sh" else b"synthetic bootstrap fixture\n" for name in FILES}
    bodies["SHA256SUMS"] = ''.join(hashlib.sha256(bodies[name]).hexdigest() + '  ' + name + '\n'
                                    for name in ('jz-node', 'ca-certificates.crt', 'install.sh',
                                                 'Dockerfile', '.dockerignore')).encode()
    with tarfile.open(path, "w:gz", format=tarfile.USTAR_FORMAT) as archive:
        folder = tarfile.TarInfo("jznode-rust-bundle/")
        folder.type, folder.mode = tarfile.DIRTYPE, 0o700
        archive.addfile(folder)
        for name in FILES:
            body = bodies[name]
            item = tarfile.TarInfo("jznode-rust-bundle/" + name)
            item.mode, item.size = 0o600, len(body)
            if name == "install.sh" and variant in ("symlink", "hardlink"):
                item.type = tarfile.SYMTYPE if variant == "symlink" else tarfile.LNKTYPE
                item.linkname, item.size = "/root/never-touch-bootstrap-target", 0
                archive.addfile(item)
            else:
                archive.addfile(item, io.BytesIO(body))
            if name == "README.md" and variant == "duplicate":
                archive.addfile(item, io.BytesIO(body))
        if variant in ("extra", "traversal"):
            name = "jznode-rust-bundle/extra" if variant == "extra" else "../bootstrap-traversal-marker"
            item = tarfile.TarInfo(name)
            item.mode, item.size = 0o600, 1
            archive.addfile(item, io.BytesIO(b"x"))
    checksum = hashlib.sha256(path.read_bytes()).hexdigest()
    if variant == "checksum":
        checksum = "0" * 64
    path.with_name(path.name + ".sha256").write_text(checksum + "  " + ARCHIVE + "\n")


def batch_cases(output, command_prefix, base_env, key, result):
    site = b"https://bootstrap.example.test"
    secret = b"  " + key.encode() + b"  "
    public_visible_text = b"  ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuv  "
    prompts = ("请输入站点 HTTPS 地址：", KEY_PROMPT,
               "请输入节点 ID 列表", "是否开始添加节点？[Y/n]（回车执行）：")
    all_ids = [str(node) for node in range(1, 101)]
    cases = [
        {"name": "batch_program_deduplicates", "ids": "17,18 17,19", "nodes": ["17", "18", "19"]},
        {"name": "batch_docker", "mode": "docker", "ids": "19,17", "nodes": ["19", "17"]},
        {"name": "batch_partial_failure", "ids": "17 18 19", "nodes": ["17", "18", "19"],
         "exits": {"18": 1}, "code": 1, "failed": ["18"]},
        {"name": "batch_existing_skip", "ids": "17 18 19", "nodes": ["17", "18", "19"],
         "exits": {"18": 20}, "skipped": ["18"]},
        {"name": "batch_limit_100", "ids": " ".join(all_ids), "nodes": all_ids},
        {"name": "batch_confirm_cancel", "ids": "17 18", "confirm": "n", "nodes": [],
         "pending": ["17", "18"], "downloads": []},
        {"name": "batch_empty_site", "site": b"", "nodes": [], "steps": 1, "downloads": []},
        {"name": "batch_empty_key", "secret": b"", "nodes": [], "steps": 2, "downloads": []},
        {"name": "batch_empty_ids", "ids": "", "nodes": [], "steps": 3, "downloads": []},
        {"name": "batch_download_failure", "ids": "17 18", "nodes": [], "code": 1,
         "variant": "download", "pending": ["17", "18"], "downloads": ["manager_raw", ARCHIVE]},
        {"name": "batch_non_terminal", "tty": False, "nodes": [], "code": 1, "downloads": []},
        {"name": "batch_site_over_4096", "site": b"s" * 4097, "nodes": [], "steps": 1,
         "raw_input": True, "code": 1, "downloads": []},
        {"name": "batch_key_over_4096", "secret": b"k" * 4097, "nodes": [], "steps": 2,
         "raw_input": True, "code": 1, "downloads": []},
        {"name": "batch_ids_over_4096", "ids": "1 " * 2048 + "1", "nodes": [], "steps": 3,
         "raw_input": True, "code": 1, "downloads": []},
        {"name": "batch_key_exact_4096", "secret": b" " * (4096 - len(secret)) + secret,
         "ids": "17", "nodes": ["17"], "raw_input": True},
        {"name": "batch_key_visible_unique_short", "secret": public_visible_text,
         "ids": "17", "nodes": ["17"]},
        {"name": "batch_key_visible_unique_4096",
         "secret": b" " * (4096 - len(public_visible_text)) + public_visible_text,
         "ids": "17", "nodes": ["17"], "raw_input": True},
        {"name": "batch_echo_off_success", "ids": "17", "nodes": ["17"], "initial_echo": False},
        {"name": "batch_echo_off_confirm_cancel", "ids": "17", "confirm": "n", "nodes": [],
         "pending": ["17"], "downloads": [], "initial_echo": False},
        {"name": "batch_echo_off_key_over_4096", "secret": b"k" * 4097, "nodes": [], "steps": 2,
         "raw_input": True, "code": 1, "downloads": [], "initial_echo": False},
        {"name": "batch_echo_off_installer_failure", "ids": "17", "nodes": ["17"],
         "exits": {"17": 1}, "code": 1, "failed": ["17"], "initial_echo": False},
    ]
    for confirmation in ("", "y", "Y", "yes", "YES", "Yes"):
        cases.append({"name": "batch_confirm_accept_" + (confirmation or "enter"),
                      "confirm": confirmation, "nodes": ["17"]})
    for confirmation in ("N", "no", "NO", "No"):
        cases.append({"name": "batch_confirm_cancel_" + confirmation,
                      "confirm": confirmation, "nodes": [], "pending": ["17"], "downloads": []})
    cases.extend([
        {"name": "batch_confirm_invalid_then_enter", "confirmations": ["invalid", ""],
         "nodes": ["17"]},
        {"name": "batch_confirm_utf8_then_enter", "confirmations": ["不是英文选项", ""],
         "nodes": ["17"]},
        {"name": "batch_confirm_invalid_then_no", "confirmations": ["invalid", "n"],
         "nodes": [], "pending": ["17"], "downloads": []},
        {"name": "batch_confirm_over_64", "confirm": "x" * 65, "nodes": [],
         "code": 1, "downloads": [], "pending": ["17"]},
        {"name": "batch_readline_backspace", "site_input": site + b"x\x7f",
         "secret_input": secret + b"x\x7f", "ids_input": b"179\x7f",
         "nodes": ["17"]},
        {"name": "batch_readline_ctrl_u", "site_input": b"wrong\x15" + site,
         "secret_input": b"wrong\x15" + secret, "ids_input": b"99\x1517",
         "nodes": ["17"]},
        {"name": "batch_readline_arrow_home", "secret_input": b"x" + secret + b"\x01\x1b[3~\x05",
         "ids_input": b"1\x1b[D\x1b[C7", "nodes": ["17"]},
        {"name": "batch_readline_confirmation_edit", "confirm": "n\u007fy",
         "nodes": ["17"]},
        {"name": "batch_literal_tab_credential", "secret": secret + b"\tvalue",
         "nodes": ["17"]},
        {"name": "batch_utf8_credential", "secret": "合成密钥".encode() + secret,
         "nodes": ["17"]},
    ])
    for invalid in ("0", "01", "2147483648", "17-19", "17;18", "17\t18", ", ,"):
        cases.append({"name": "batch_invalid_ids_" + str(len(cases)), "ids": invalid,
                      "steps": 3, "nodes": [], "code": 1, "downloads": []})
    cases.append({"name": "batch_limit_101", "ids": " ".join(all_ids + ["101"]),
                  "steps": 3, "nodes": [], "code": 1, "downloads": []})
    for extra in (["--node-id", "17"], ["--version", "v0.1.2"], ["--replace-legacy"],
                  ["--bind-ipv4", "127.0.0.1"], ["--bind-ipv6", "off"],
                  ["--proxy-protocol", "required"], ["--batch-add"]):
        cases.append({"name": "batch_conflict_" + str(len(cases)), "extra": extra,
                      "steps": 0, "nodes": [], "code": 1, "downloads": []})
    for code in (130, 143):
        cases.append({"name": "batch_child_exit_" + str(code), "ids": "17 18 19",
                      "nodes": ["17"], "exits": {"17": code}, "code": code,
                      "failed": ["17"], "pending": ["18", "19"]})
    for kind in ("ctrl_c", "term", "parent_term"):
        code = 130 if kind == "ctrl_c" else 143
        cases.append({"name": "batch_active_" + kind, "ids": "17 18 19", "nodes": ["17"],
                      "hold": "17", "interrupt": ("synthetic_installer_waiting", kind),
                      "code": code, "failed": [] if kind == "parent_term" else ["17"],
                      "pending": ["18", "19"]})
    for step in range(4):
        cases.append({"name": "batch_input_ctrl_c_" + str(step), "ids": "17 18", "nodes": [],
                      "steps": step, "interrupt": (prompts[step], "ctrl_c"), "code": 130,
                      "downloads": [], **({"pending": ["17", "18"]} if step == 3 else {})})
    for kind in ("term", "parent_term"):
        cases.append({"name": "batch_key_input_" + kind, "nodes": [], "steps": 1,
                      "interrupt": (prompts[1], kind), "code": 143, "downloads": []})
    for initial_echo in (True, False):
        for step, label in enumerate(("site", "key", "ids", "confirm")):
            cases.append({"name": "batch_" + label + "_eof_echo_" + str(int(initial_echo)),
                          "ids": "17", "nodes": [], "steps": step,
                          "interrupt": (prompts[step], "eof"), "code": 1, "downloads": [],
                          "initial_echo": initial_echo,
                          **({"pending": ["17"]} if step == 3 else {})})
    for kind in ("ctrl_c", "term", "parent_term"):
        cases.append({"name": "batch_echo_off_key_" + kind, "nodes": [], "steps": 1,
                      "interrupt": (prompts[1], kind), "code": 130 if kind == "ctrl_c" else 143,
                      "downloads": [], "initial_echo": False})
    for kind in ("ctrl_c", "term", "parent_term"):
        cases.append({"name": "batch_register_" + kind, "ids": "17", "nodes": ["17"],
                      "register_wait": True, "interrupt": ("synthetic_registration_waiting", kind),
                      "code": 130 if kind == "ctrl_c" else 143})

    for case in cases:
        name = case["name"]
        folder = output / name
        folder.mkdir(mode=0o700)
        archive = folder / ARCHIVE
        build_archive(archive, "valid")
        record, downloads = folder / "invocations.jsonl", folder / "downloads.txt"
        env = dict(base_env)
        env.update(SRNODES_TEST_ARCHIVE=str(archive), SRNODES_TEST_RESULT=str(record),
                   SRNODES_TEST_DOWNLOADS=str(downloads), SRNODES_TEST_FAILURE=case.get("variant", "valid"),
                   SRNODES_TEST_BATCH_EXITS=json.dumps(case.get("exits", {})),
                   SRNODES_TEST_BATCH_HOLD=case.get("hold", ""),
                   SRNODES_TEST_REGISTER_WAIT="1" if case.get("register_wait") else "0")
        mode = case.get("mode", "program")
        command = [*command_prefix, mode, "--batch-add", *case.get("extra", [])]
        entered_secret = case.get("secret", secret)
        transcript_secrets = [entered_secret, entered_secret.strip(), key.encode(),
                              case.get("secret_input", b"")]
        steps = case.get("steps", 4) if case.get("tty", True) else 0
        if case.get("tty", True):
            confirmations = case.get("confirmations", [case.get("confirm", "")])
            inputs = [case.get("site_input", case.get("site", site)),
                      case.get("secret_input", case.get("secret", secret)),
                      case.get("ids_input", case.get("ids", "17").encode()),
                      *[value.encode() for value in confirmations]]
            case_prompts = [*prompts[:3], *[prompts[3] for _ in confirmations]]
            if "confirmations" in case:
                steps = len(case_prompts)
            completed = interactive_run(command, env, inputs[:steps], case_prompts[:steps], case.get("interrupt"),
                                        case.get("raw_input", False), check_terminal=True,
                                        evidence=(folder, transcript_secrets),
                                        initial_echo=case.get("initial_echo", True))
        else:
            completed = subprocess.run(command, input=b"", env=env, stdout=subprocess.PIPE,
                                       stderr=subprocess.PIPE, timeout=45, check=False)
        transcript = completed.stdout + completed.stderr
        save_redacted_transcript(folder, transcript, transcript_secrets)
        require(completed.returncode == case.get("code", 0), name + "_exit_status")
        if "confirmations" in case:
            require("请输入 y 或 n，直接回车执行。".encode() in transcript,
                    name + "_invalid_confirmation_reprompt")
        records = [json.loads(line) for line in record.read_text().splitlines()] if record.exists() else []
        require([item["node"] for item in records] == case["nodes"], name + "_serial_node_order")
        for item in records:
            data = site + b"\n" + case.get("secret", secret) + b"\n" + item["node"].encode() + b"\n"
            require(item == {"node": item["node"], "args": [mode, "--create-only"],
                             "stdin_sha256": hashlib.sha256(data).hexdigest(),
                             "credential_in_environment": False, "credential_in_arguments": False},
                    name + "_private_input_contract")
        check_credential_output(transcript, entered_secret, case.get("tty", True) and steps > 1,
                                transcript_secrets)
        expected_downloads = case.get("downloads", ["manager_raw", ARCHIVE, ARCHIVE + ".sha256"])
        require((downloads.read_text().splitlines() if downloads.exists() else []) == expected_downloads,
                name + "_single_download")
        if ARCHIVE in expected_downloads:
            require(("安装包版本：" + env["SRNODES_TEST_VERSION"]).encode() in transcript,
                    name + "_release_version_displayed")
        if records or "pending" in case:
            failed, skipped = case.get("failed", []), case.get("skipped", [])
            success = [node for node in case["nodes"] if node not in failed and node not in skipped]
            for label, ids in (("成功", success), ("失败", failed), ("跳过", skipped),
                               ("未执行", case.get("pending", []))):
                line = label + "（" + str(len(ids)) + "）：" + (" " + " ".join(ids) if ids else "无")
                require(line.encode() in transcript, name + "_summary_" + label)
        result["checks"].append({"name": name, "status": "passed", "exit_code": completed.returncode})


def update_cases(output, command_prefix, base_env, result):
    root = Path('/etc/jznode-rust')
    require(not root.exists() and not root.is_symlink(), 'update_fixture_requires_fresh_config_root')
    cases = [
        {'name': 'update_mixed_three'},
        {'name': 'update_no_nodes', 'ids': []},
        {'name': 'update_no_nodes_old_package', 'ids': [], 'variant': 'unsupported_update'},
        {'name': 'update_uninstalled_skip', 'exits': {'902': 20}, 'skipped': ['902']},
        {'name': 'update_middle_failure', 'exits': {'902': 42}, 'code': 42,
         'visited': ['901', '902'], 'failed': ['902'], 'pending': ['903']},
        {'name': 'update_first_failure', 'exits': {'901': 1}, 'code': 1,
         'visited': ['901'], 'failed': ['901'], 'pending': ['902', '903']},
        {'name': 'update_invalid_managed', 'invalid': 'managed', 'code': 1, 'visited': [],
         'failed': ['902'], 'pending': ['901', '903']},
        {'name': 'update_changed_config', 'invalid': 'config.json', 'code': 1, 'visited': [],
         'failed': ['902'], 'pending': ['901', '903']},
        {'name': 'update_old_release_rejected', 'variant': 'unsupported_update', 'code': 1, 'visited': []},
        {'name': 'update_capability_extra_output_rejected', 'variant': 'malformed_capability',
         'code': 1, 'visited': []},
        {'name': 'update_download_failure', 'variant': 'download', 'code': 1, 'visited': []},
        {'name': 'update_registration_failure', 'register_fail': True, 'code': 1},
        {'name': 'update_ctrl_c', 'interrupt': 'ctrl_c', 'code': 130, 'visited': ['901', '902'],
         'failed': ['902'], 'pending': ['903']},
        {'name': 'update_parent_term', 'interrupt': 'parent_term', 'code': 143, 'visited': ['901', '902'],
         'failed': ['902'], 'pending': ['903']},
    ]
    for kind, code in [('ctrl_c', 130), ('parent_term', 143)]:
        cases.append({'name': 'update_capability_' + kind, 'interrupt': kind, 'code': code,
                      'phase': 'capability', 'visited': [], 'pending': ['901', '902', '903']})
        cases.append({'name': 'update_registration_' + kind, 'interrupt': kind, 'code': code,
                      'phase': 'registration'})
    cases.extend([
        {'name': 'update_capability_no_tty_parent_term', 'interrupt': 'parent_term', 'code': 143,
         'phase': 'capability', 'tty': False, 'visited': [], 'pending': ['901', '902', '903']},
        {'name': 'update_registration_no_tty_parent_term', 'interrupt': 'parent_term', 'code': 143,
         'phase': 'registration', 'tty': False},
    ])
    for case in cases:
        name = case['name']
        folder = output / name
        folder.mkdir(mode=0o700)
        archive, record, downloads = folder / ARCHIVE, folder / 'invocations.jsonl', folder / 'downloads.txt'
        variant = case.get('variant', 'valid')
        build_archive(archive, variant)
        ids = case.get('ids', ['901', '902', '903'])
        root.mkdir(mode=0o700)
        root_identity = identity(root)
        try:
            (root / 'deploy.lock').write_text('')
            snapshots = {}
            for node in ids:
                directory = root / node
                directory.mkdir(mode=0o700)
                config = directory / 'config.json'
                config.write_text('synthetic-private-config-' + node)
                (directory / 'DNS.toml').write_text('synthetic-private-dns-' + node)
                (directory / 'managed').write_text('\n'.join(['jznode-rust-managed-v1', node, 'a' * 64,
                    'docker' if node == '903' else 'program', hashlib.sha256(config.read_bytes()).hexdigest()]) + '\n')
            if case.get('invalid'):
                (root / '902' / case['invalid']).write_text('synthetic-invalid-identity')
            for path in root.glob('*/*'):
                snapshots[str(path)] = (identity(path), path.read_bytes())
            previous_manager = (identity(MANAGER_COMMAND), MANAGER_COMMAND.read_bytes(),
                                (MANAGER_ROOT / 'managed').read_bytes())
            env = dict(base_env, SRNODES_TEST_ARCHIVE=str(archive), SRNODES_TEST_RESULT=str(record),
                       SRNODES_TEST_FAILURE=variant, SRNODES_TEST_DOWNLOADS=str(downloads),
                       SRNODES_TEST_GH_CALL=str(folder / 'gh-called'),
                       SRNODES_TEST_UPDATE_EXITS=json.dumps(case.get('exits', {})),
                       SRNODES_TEST_UPDATE_REGISTER_FAIL='1' if case.get('register_fail') else '0',
                       SRNODES_TEST_UPDATE_HOLD='902' if case.get('interrupt') and not case.get('phase') else '',
                       SRNODES_TEST_UPDATE_CAPABILITY_HOLD='1' if case.get('phase') == 'capability' else '0',
                       SRNODES_TEST_UPDATE_REGISTER_HOLD='1' if case.get('phase') == 'registration' else '0',
                       SRNODES_TEST_UPDATE_PROBE=str(folder / 'process.json'))
            command = [*command_prefix, '--update-all']
            if case.get('interrupt'):
                marker = {'capability': 'synthetic_capability_waiting',
                          'registration': 'synthetic_update_registration_waiting'}.get(
                              case.get('phase'), 'synthetic_update_waiting')
                if case.get('tty', True):
                    completed = interactive_run(command, env, [], [],
                        (marker, case['interrupt']), check_terminal=True,
                        evidence=(folder, []))
                else:
                    completed = nonterminal_update_run(command, env, marker, folder)
            else:
                completed = subprocess.run(command, input=b'', env=env, stdout=subprocess.PIPE,
                                           stderr=subprocess.PIPE, timeout=45, check=False)
            transcript = completed.stdout + completed.stderr
            save_redacted_transcript(folder, transcript, [])
            require(completed.returncode == case.get('code', 0), name + '_exit')
            visited = case.get('visited', ids)
            entries = [json.loads(line) for line in record.read_text().splitlines()] if record.exists() else []
            require([entry['node'] for entry in entries] == visited, name + '_ordered_nodes')
            for entry in entries:
                node = entry['node']
                require(entry['args'] == ['docker' if node == '903' else 'program', '--node-id', node,
                         '--update-existing', hashlib.sha256((root / node / 'managed').read_bytes()).hexdigest()],
                        name + '_exact_identity_and_preserve_state_flag')
                require(entry['stdin_sha256'] == hashlib.sha256(b'').hexdigest()
                        and not entry['credential_in_environment'] and not entry['credential_in_arguments'],
                        name + '_no_credentials')
            expected_downloads = ['manager_raw', ARCHIVE]
            if variant != 'download': expected_downloads.append(ARCHIVE + '.sha256')
            require(downloads.read_text().splitlines() == expected_downloads, name + '_one_bundle_download')
            require(all(identity(Path(path)) == old_identity and Path(path).read_bytes() == data
                        for path, (old_identity, data) in snapshots.items()), name + '_config_dns_managed_unchanged')
            success = case.get('code', 0) == 0
            if case.get('phase') == 'registration':
                # Atomic publication may already have happened. Require a valid
                # resumable registration, not restoration of the previous inode.
                check = subprocess.run(['/bin/bash', base_env['SRNODES_TEST_MANAGER'], '--check-register'],
                                       input=b'', stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                       timeout=10, check=False)
                require(check.returncode == 0, name + '_registration_remains_resumable')
                require(MANAGER_COMMAND.read_bytes() == previous_manager[1], name + '_registered_bytes_valid')
            else:
                require((identity(MANAGER_COMMAND) != previous_manager[0]) == success, name + '_register_only_after_success')
                require(MANAGER_COMMAND.read_bytes() == previous_manager[1]
                        and (MANAGER_ROOT / 'managed').read_bytes() == previous_manager[2], name + '_manager_identity')
            require(('全部节点处理及 SR 管理程序更新完成。'.encode() in transcript) == success,
                    name + '_completion_status')
            if variant == 'valid':
                skipped, failed, pending = case.get('skipped', []), case.get('failed', []), case.get('pending', [])
                succeeded = [node for node in visited if node not in skipped + failed]
                for label, values in [('成功', succeeded), ('失败', failed), ('跳过', skipped), ('未执行', pending)]:
                    text = label + '（' + str(len(values)) + '）：' + (' ' + ' '.join(values) if values else '无')
                    require(text.encode() in transcript, name + '_summary_' + label)
            if case.get('interrupt'):
                probe_path = folder / 'process.json'
                probe = json.loads(probe_path.read_text())
                for process in [probe, *([probe['helper']] if 'helper' in probe else [])]:
                    process_path = Path('/proc') / str(process['pid']) / 'stat'
                    if process_path.exists():
                        fields = process_path.read_text().split(') ', 1)[1].split()
                        require(fields[19] != process['starttime'] or fields[0] == 'Z', name + '_child_stopped')
                require(not probe_path.with_suffix('.continued').exists(), name + '_no_continuation_after_cancel')
                if case.get('phase') != 'registration':
                    expected_marker = 'capability-stopped' if case.get('phase') == 'capability' else 'rollback-completed'
                    require(probe_path.with_suffix('.cancelled').read_text() == expected_marker,
                            name + '_cancellation_waited')
            result['checks'].append({'name': name, 'status': 'passed', 'exit_code': completed.returncode})
        finally:
            require(identity(root) == root_identity and not root.is_symlink(), 'update_fixture_root_changed')
            shutil.rmtree(root)


def main():
    os.umask(0o077)
    output = None
    cache_identity = None
    manager_identity = None
    baseline_verified = False
    result = {"status": "failed", "checks": [], "mock_download": True,
              "real_github_download_tested": False, "tty_tested": False}
    try:
        parser = Parser(allow_abbrev=False, add_help=False)
        for name in ("script", "manager", "fixture", "output"):
            parser.add_argument("--" + name, type=Path, required=True)
        args = parser.parse_args()
        require(sys.platform == "linux" and os.geteuid() == 0 and os.uname().machine == "x86_64",
                "isolated_linux_amd64_root_required")
        safe(args.script)
        safe(args.fixture)
        safe(args.manager)
        source = args.script.read_text()
        manager_commit = re.search(r"^manager_commit=([0-9a-f]{40})$", source, re.M)
        require(manager_commit is not None, "pinned_manager_commit")
        default_version = re.search(r"^version=(v[0-9]+\.[0-9]+\.[0-9]+)$", source, re.M)
        require(default_version is not None, "default_release_version")
        manager_sha = hashlib.sha256(args.manager.read_bytes()).hexdigest()
        require("manager_sha256=" + manager_sha + "\n" in source, "pinned_manager_digest")
        spec = importlib.util.spec_from_file_location("srnodes_bootstrap_fixture", args.fixture)
        require(spec is not None and spec.loader is not None, "fixture_module")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        module.Fixture.isolation(Probe())
        require(not CACHE.exists() and not CACHE.is_symlink(), "release_cache_must_not_exist")
        require(not MANAGER_COMMAND.exists() and not MANAGER_COMMAND.is_symlink(), "manager_command_must_not_exist")
        require(not MANAGER_ROOT.exists() and not MANAGER_ROOT.is_symlink(), "manager_root_must_not_exist")
        baseline_verified = True
        require(not args.output.exists() and not args.output.is_symlink(), "output_must_be_new")
        safe(args.output.parent, directory=True)
        require(args.output.is_absolute() and ".." not in args.output.parts, "absolute_output_required")
        args.output.mkdir(mode=0o700)
        output = args.output
        recorder = output / "record.py"
        recorder.write_text(RECORDER)
        key = secrets.token_hex(24)
        data = ("https://bootstrap.example.test\n" + key + "\n17\n").encode()
        cases = [
            ("manager_only", "valid", ["--install-manager"], b"", True),
            ("manager_fallback", "manager_fallback", [], data, True),
            ("manager_download", "manager_download", [], data, False),
            ("manager_checksum", "manager_checksum", [], data, False),
            ("tty_chinese_initial", "valid", [], data, True),
            ("default_program", "valid", [], data, True),
            ("invalid_mode", "valid", ["invalid"], data, False),
            ("empty_mode", "valid", [""], data, False),
            ("initial_options", "valid", ["program", "--bind-ipv4", "127.0.0.2",
                "--bind-ipv6", "off", "--proxy-protocol", "required"], data, True),
            ("upgrade_without_credentials", "valid", ["docker", "--node-id", "17"], b"", True),
            ("explicit_release_version", "valid", ["program", "--version", "v0.1.0"], data, True),
            ("inherited_github_tokens", "valid", ["program"], data, True),
            ("node_id_settings_conflict", "valid", ["program", "--node-id", "17",
                "--proxy-protocol", "required"], data, False),
            ("duplicate_option", "valid", ["program", "--bind-ipv4", "127.0.0.2",
                "--bind-ipv4", "127.0.0.3"], data, False),
            ("version_path_rejected", "valid", ["program", "--version", "../v0.1.1"], data, False),
        ]
        cases += [(kind, kind, ["program"], data, False)
                  for kind in ("download", "checksum_download", "checksum", "extra", "traversal",
                               "duplicate", "symlink", "hardlink")]
        single_tty_cases = {
            "tty_chinese_initial": None,
            "tty_chinese_installer_failure": None,
            "tty_chinese_site_ctrl_c": (0, "ctrl_c"),
            "tty_chinese_key_ctrl_c": (1, "ctrl_c"),
            "tty_chinese_node_ctrl_c": (2, "ctrl_c"),
            "tty_chinese_key_term": (1, "term"),
            "tty_chinese_key_parent_term": (1, "parent_term"),
            "tty_chinese_key_eof": (1, "eof"),
        }
        for repeat in range(1, 6):
            single_tty_cases["tty_chinese_site_ctrl_c_repeat_" + str(repeat)] = (0, "ctrl_c")
        site, secret, node = data.splitlines()
        single_tty_inputs = {
            "tty_readline_backspace": [site + b"x\x7f", secret + b"x\x7f", node + b"9\x7f"],
            "tty_readline_ctrl_u": [b"wrong\x15" + site, b"wrong\x15" + secret, b"99\x15" + node],
            "tty_readline_arrow_home": [site, b"x" + secret + b"\x01\x1b[3~\x05",
                                        b"1\x1b[D\x1b[C7"],
        }
        single_tty_cases.update({name: None for name in single_tty_inputs})
        single_failures = {"tty_chinese_installer_failure", "tty_chinese_installer_failure_echo_off"}
        single_echo_off = set()
        for name, interruption in tuple(single_tty_cases.items()):
            echo_off_name = name + "_echo_off"
            single_tty_cases[echo_off_name] = interruption
            single_echo_off.add(echo_off_name)
            if name in single_tty_inputs:
                single_tty_inputs[echo_off_name] = single_tty_inputs[name]
        cases += [(name, "installer_failure" if name in single_failures else "valid", [], data,
                   interruption is None and name not in single_failures)
                  for name, interruption in single_tty_cases.items() if name != "tty_chinese_initial"]
        source_digest = hashlib.sha256(args.script.read_bytes()).hexdigest()
        for name, variant, arguments, stdin, success in cases:
            folder = output / name
            folder.mkdir(mode=0o700)
            archive = folder / ARCHIVE
            build_archive(archive, variant)
            record = folder / "invocation.json"
            downloads = folder / "downloads.txt"
            gh_call = folder / "gh-called.txt"
            env = dict(os.environ)
            for variable in ("GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN"):
                env.pop(variable, None)
            env.update(SRNODES_TEST_ARCHIVE=str(archive), SRNODES_TEST_RECORDER=str(recorder),
                       SRNODES_TEST_RESULT=str(record), SRNODES_TEST_FAILURE=variant,
                       SRNODES_TEST_DOWNLOADS=str(downloads), SRNODES_TEST_GH_CALL=str(gh_call),
                       SRNODES_TEST_MANAGER=str(args.manager),
                       SRNODES_TEST_MANAGER_COMMIT=manager_commit.group(1),
                       SRNODES_TEST_SINGLE_EXIT="1" if name in single_failures else "0",
                       SRNODES_TEST_VERSION="v0.1.0" if name == "explicit_release_version" else default_version.group(1),
                       GH_HOST="wrong-host.example.test")
            if name == "inherited_github_tokens":
                env.update(GH_TOKEN="synthetic-unused-gh-token", GITHUB_TOKEN="synthetic-unused-github-token")
            command = ["/bin/bash", "--noprofile", "--norc", "-c", CURL_FIXTURE,
                       "bootstrap-fixture", str(args.script), *arguments]
            steps = 0
            if name in single_tty_cases:
                interruption = single_tty_cases[name]
                single_prompts = ("请输入站点 HTTPS 地址：", KEY_PROMPT, "请输入节点 ID：")
                steps = interruption[0] if interruption else 3
                interrupt = (single_prompts[steps], interruption[1]) if interruption else None
                completed = interactive_run(command, env, single_tty_inputs.get(name, stdin.splitlines())[:steps],
                                            single_prompts[:steps], interrupt, check_terminal=True,
                                            evidence=(folder, [key.encode()]),
                                            initial_echo=name not in single_echo_off)
                result["tty_tested"] = True
            else:
                completed = subprocess.run(command, input=stdin, env=env, stdout=subprocess.PIPE,
                                           stderr=subprocess.PIPE, timeout=45, check=False)
            if cache_identity is None and CACHE.exists():
                cache_identity = identity(CACHE)
            if manager_identity is None and MANAGER_ROOT.exists():
                manager_identity = identity(MANAGER_ROOT)
            transcript = completed.stdout + completed.stderr
            save_redacted_transcript(folder, transcript, [key.encode()])
            require((completed.returncode == 0) == success, name + "_exit_status")
            installer_reached = (success and name != "manager_only") or name in single_failures
            require(record.exists() == installer_reached, name + "_installer_reachability")
            require(not gh_call.exists(), name + "_github_cli_not_used")
            expected_downloads = ["manager_raw", ARCHIVE, ARCHIVE + ".sha256"]
            if name in ("invalid_mode", "empty_mode", "node_id_settings_conflict",
                        "duplicate_option", "version_path_rejected"):
                expected_downloads = []
            elif variant == "download":
                expected_downloads = ["manager_raw", ARCHIVE]
            elif name in ("manager_only", "manager_checksum"):
                expected_downloads = ["manager_raw"]
            elif name == "manager_download":
                expected_downloads = ["manager_raw", "manager_api"]
            elif name == "manager_fallback":
                expected_downloads.insert(1, "manager_api")
            require((downloads.read_text().splitlines() if downloads.exists() else []) == expected_downloads,
                    name + "_anonymous_download_contract")
            if ARCHIVE in expected_downloads:
                require(("安装包版本：" + env["SRNODES_TEST_VERSION"]).encode() in transcript,
                        name + "_release_version_displayed")
            else:
                require("安装包版本：".encode() not in transcript, name + "_no_unrequested_release_display")
            if success:
                require(MANAGER_COMMAND.is_file() and not MANAGER_COMMAND.is_symlink()
                        and hashlib.sha256(MANAGER_COMMAND.read_bytes()).hexdigest() == manager_sha,
                        name + "_manager_registered")
            if installer_reached:
                item = json.loads(record.read_text())
                installer_arguments = ["program"] if not arguments or name == "explicit_release_version" else arguments
                require(item == {"args": installer_arguments, "stdin_sha256": hashlib.sha256(stdin).hexdigest(),
                                 "credential_in_environment": False, "credential_in_arguments": False},
                        name + "_arguments_or_stdin")
                require(b"synthetic_installer_reached" in completed.stderr, name + "_installer_stderr")
            check_credential_output(transcript, key.encode(), name in single_tty_cases and steps > 1,
                                    [key.encode()])
            result["checks"].append({"name": name, "status": "passed", "exit_code": completed.returncode})
        batch_cases(output, ["/bin/bash", "--noprofile", "--norc", "-c", CURL_FIXTURE,
                             "bootstrap-fixture", str(args.script)], env, key, result)
        update_cases(output, ["/bin/bash", "--noprofile", "--norc", "-c", CURL_FIXTURE,
                             "bootstrap-fixture", str(args.script)], env, result)
        from profiles import profile_cases
        profile_cases(sys.modules[__name__], output,
                      ["/bin/bash", "--noprofile", "--norc", "-c", CURL_FIXTURE,
                       "bootstrap-fixture", str(args.script)], env, key, result)
        from inline_api import inline_api_cases
        inline_api_cases(sys.modules[__name__], output,
                         ["/bin/bash", "--noprofile", "--norc", "-c", CURL_FIXTURE,
                          "bootstrap-fixture", str(args.script)], env, key, result)
        require(hashlib.sha256(args.script.read_bytes()).hexdigest() == source_digest, "source_changed")
        require(not (CACHE / "bootstrap-traversal-marker").exists(), "archive_traversal")
        result["status"] = "passed"
    except BaseException as error:
        result["failure_type"] = type(error).__name__
        if isinstance(error, Failure):
            result["failure_code"] = str(error)
    finally:
        if baseline_verified and manager_identity is None and (
                MANAGER_ROOT.exists() or MANAGER_ROOT.is_symlink()
                or MANAGER_COMMAND.exists() or MANAGER_COMMAND.is_symlink()):
            result["manager_cleanup_completed"] = False
            result["manager_cleanup_error"] = "unrecorded_manager_state_retained"
            result["status"] = "failed"
        if baseline_verified and cache_identity is None and (CACHE.exists() or CACHE.is_symlink()):
            result["cleanup_completed"] = False
            result["cleanup_error"] = "unrecorded_cache_state_retained"
            result["status"] = "failed"
        if manager_identity is not None:
            try:
                require(identity(MANAGER_ROOT) == manager_identity and not MANAGER_ROOT.is_symlink(),
                        "manager_identity_changed")
                require({item.name for item in MANAGER_ROOT.iterdir()} == {"managed", "register.lock"},
                        "unexpected_manager_files")
                safe(MANAGER_COMMAND)
                require(hashlib.sha256(MANAGER_COMMAND.read_bytes()).hexdigest() == manager_sha,
                        "registered_manager_changed")
                MANAGER_COMMAND.unlink()
                shutil.rmtree(MANAGER_ROOT)
                result["manager_cleanup_completed"] = True
            except Exception:
                result["manager_cleanup_completed"] = False
                result["status"] = "failed"
        if cache_identity is not None:
            try:
                require(identity(CACHE) == cache_identity and not CACHE.is_symlink(), "cache_identity_changed")
                shutil.rmtree(CACHE)
                result["cleanup_completed"] = True
            except Exception:
                result["cleanup_completed"] = False
                result["status"] = "failed"
        if output:
            (output / "result.json").write_text(json.dumps(result, indent=2))
        print(json.dumps({"status": result["status"], "checks": len(result["checks"]),
                          "mock_download": True}))
    return 0 if result["status"] == "passed" else 1


if __name__ == "__main__":
    sys.exit(main())
