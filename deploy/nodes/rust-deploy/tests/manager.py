#!/usr/bin/env python3
"""Isolated Linux-only manager regression; systemd/Docker are explicit mocks."""
import argparse
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import pty
import re
import select
import signal
import shutil
import socket
import stat
import subprocess
import sys
import termios
import time


CONFIG = Path('/etc/jznode-rust')
PROGRAM = Path('/opt/jznode-rust')
REGISTRY = Path('/usr/local/lib/srnodes-manager')
COMMAND = Path('/usr/local/bin/SR')
SOCKET = Path('/var/run/docker.sock')
UNIT_ROOT = Path('/etc/systemd/system')
NODE_IDS = (901, 902, 903)
SITE_SHA = 'a' * 64
CONTAINER = 'b' * 64


class Failure(Exception):
    pass


def require(condition, code):
    if not condition:
        raise Failure(code)


def identity(path):
    item = path.lstat()
    return item.st_dev, item.st_ino


def present(path):
    return path.exists() or path.is_symlink()


def safe(path, directory=False):
    require(path.is_absolute() and '..' not in path.parts, 'absolute_path_required')
    for parent in reversed((path.parent, *path.parent.parents)):
        info = parent.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
                'unsafe_ancestor')
    info = path.lstat()
    require((stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode))
            and info.st_uid == 0 and not info.st_mode & 0o022
            and (directory or info.st_nlink == 1), 'unsafe_input')


def write(path, text, mode=0o600):
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(text.encode() if isinstance(text, str) else text)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def process_stopped(probe):
    try:
        fields = (Path('/proc') / str(probe['pid']) / 'stat').read_text().split(') ', 1)[1].split()
        return fields[19] != probe['starttime'] or fields[0] == 'Z'
    except FileNotFoundError:
        return True


class Probe:
    def check(self, name, condition=True, **evidence):
        require(condition, name)


WRAPPER = r'''
timeout() {
    if [[ ${SR_MANAGER_SLOW_QUERY-} == 1 ]]; then
        local -a original=("$@") options=()
        if [[ ${1-} == --foreground ]]; then options+=("$1"); shift; fi
        options+=("$1" "$2")
        command timeout "${options[@]}" python3 "$SR_MANAGER_BACKEND" "${original[@]}"
    else python3 "$SR_MANAGER_BACKEND" "$@"; fi
}
curl() { python3 "$SR_MANAGER_BACKEND" curl "$@"; }
sha256sum() {
    if [[ ${SR_MANAGER_SLOW_DIGEST-} == 1 && ${2-} == /etc/jznode-rust/901/config.json ]]; then
        python3 "$SR_MANAGER_BACKEND" blocked-digest
    else command sha256sum "$@"; fi
}
export -f timeout curl sha256sum
exec /bin/bash "$@"
'''

BACKEND = r'''import json,os,pathlib,signal,subprocess,sys,time
path=pathlib.Path(os.environ['SR_MANAGER_STATE'])
state=json.loads(path.read_text())
args=sys.argv[1:]
with pathlib.Path(os.environ['SR_MANAGER_CALLS']).open('a') as log:
    log.write(json.dumps(args)+'\n')
def done(value='',code=0):
    path.write_text(json.dumps(state))
    if value: print(value)
    sys.exit(code)
def blocked_probe():
    signal.signal(signal.SIGTERM,signal.SIG_IGN)
    signal.signal(signal.SIGINT,signal.SIG_IGN)
    process=pathlib.Path('/proc/self/stat').read_text().split(') ',1)[1].split()
    probe={'pid':os.getpid(),'starttime':process[19],'pgid':os.getpgrp(),
           'ignores_term':signal.getsignal(signal.SIGTERM)==signal.SIG_IGN,
           'timeout_ancestors':[]}
    parent=int(process[1])
    while parent>1:
        directory=pathlib.Path('/proc')/str(parent)
        status=(directory/'stat').read_text().split(') ',1)[1].split()
        command=(directory/'cmdline').read_bytes().decode().rstrip('\0').split('\0')
        if command and pathlib.Path(command[0]).name=='timeout':
            probe['timeout_ancestors'].append({'pid':parent,'pgid':int(status[2]),
                                              'starttime':status[19],'command':command})
            if '--menu-snapshot' in command: break
        parent=int(status[1])
    pathlib.Path(os.environ['SR_MANAGER_PROBE']).write_text(json.dumps(probe))
    while True: time.sleep(1)
if args[0]=='blocked-digest': blocked_probe()
if args[0]=='curl':
    url=args[-1]
    out=pathlib.Path(args[args.index('--output')+1])
    assert args[1]=='--disable' and args[args.index('--proto')+1]=='=https'
    if state.get('download')=='fail':
        out.write_text('printf partial_script_must_not_run\n')
        done(code=22)
    if 'raw.githubusercontent.com' in url:
        out.write_text('printf partial_script_must_not_run\n')
        done(code=22)
    assert args[args.index('--header')+1]=='Accept: application/vnd.github.raw+json'
    assert url=='https://api.github.com/repos/ydali950-design/SRnodes/contents/deploy.sh?ref=main'
    out.write_text('#!/bin/bash\nexec python3 "$SR_MANAGER_BACKEND" install "$@"\n')
    done()
if args[0]=='install':
    state['installer_args']=args[1:]
    if state.get('installer_fail'):
        done('synthetic_installer_failed',42)
    if state.get('deployment_wait') or (state.get('batch_wait') and '--batch-add' in args):
        state['installer_process']={'pid':os.getpid(),'ppid':os.getppid(),
                                    'pgid':os.getpgrp(),'sid':os.getsid(0),
                                    'sigint_handler':str(signal.getsignal(signal.SIGINT))}
        path.write_text(json.dumps(state))
        signal.signal(signal.SIGTERM, lambda *_: done('synthetic_batch_cancelled',143))
        print('synthetic_batch_waiting',flush=True)
        time.sleep(1)
        state['installer_continued']=True
    if (args[1:]==['--update-all'] or
        (len(args)==4 and args[1] in ('program','docker') and args[2]=='--node-id')):
        script=os.environ['SR_MANAGER_NEXT_SCRIPT']
        for action in ('--check-register','--register'):
            result=subprocess.run(['/bin/bash',script,action],stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE,check=False,timeout=10)
            if result.returncode: done('synthetic_registration_failed',result.returncode)
    done('synthetic_installer_reached')
if args[0]=='--foreground': args=args[1:]
assert args[0]=='--kill-after=2s' and args[1].endswith('s')
budget=int(args[1][:-1])
args=args[2:]
command=args.pop(0)
if command=='systemctl':
    if (os.environ.get('SR_MANAGER_SLOW_QUERY')=='1' and
        args==['show','--property=FragmentPath','--value','jznode-rust-901.service']):
        blocked_probe()
    if args==['daemon-reload']:
        if state.pop('reload_fail_once',False): done(code=1)
        done()
    unit=args[-1]
    assert unit in ('jznode-rust-901.service','jznode-rust-902.service')
    node=unit.split('-')[-1].split('.')[0]
    if args[0]=='is-enabled':
        if state.get('enabled_failure'): done(code=2)
        done(code=0 if state.get('enabled',True) else 1)
    if args[0] in ('enable','disable'):
        state['enabled']=args[0]=='enable'
        done()
    if args[0]=='show':
        prop=args[1]
        if state.get('slow_queries'):
            time.sleep(budget)
            done(code=124)
        if state.get('read_failure')==prop: done(code=1)
        if prop=='--property=FragmentPath': done('/etc/systemd/system/'+unit)
        if prop=='--property=DropInPaths': done('/etc/override.conf' if state.get('drop_in') else '')
        if prop=='--property=ActiveState': done(state[node])
    assert args[0] in ('start','stop','restart')
    state[node]='inactive' if args[0]=='stop' else 'active'
    if args[0]=='stop' and state.pop('replace_unit_on_stop',False):
        unit_path=pathlib.Path('/etc/systemd/system')/unit
        replaced=unit_path.with_name(unit+'.test-replacement')
        replaced.write_text('synthetic replaced unit\n')
        replaced.replace(unit_path)
    done()
if command=='journalctl':
    assert args==['--unit','jznode-rust-901.service','--lines','100','--no-pager','--output','cat']
    done('synthetic_log')
if command.startswith('/opt/jznode-rust/nodes/'):
    if args==['--version']:
        done(state.get('runtime_version','JZ-Speed-Cloud-Node/0.1.1'))
    assert args[0]=='health' and args[1]=='--config'
    done(code=1 if state.get('health_failure') else 0)
assert command=='docker' and args[:2]==['--host','unix:///var/run/docker.sock']
args=args[2:]
if args[:2]==['container','ls']:
    done('b'*64+'|'+state.get('container_name','jznode-903'))
if args[:2]==['container','inspect']:
    if args[3]=='{{.Name}}': done('/'+state.get('container_name','jznode-903'))
    if args[3]=='{{.HostConfig.RestartPolicy.Name}}': done(state.get('policy','unless-stopped'))
    if args[-1]=='jznode-903':
        if state.get('container_name','jznode-903')!='jznode-903': done(code=1)
        done('b'*64+'|/jznode-903|' + ('c'*64 if state.get('wrong_container') else 'a'*64) + '|903|rust-v1|absent')
    assert args[-1]=='b'*64 and args[3]=='{{.State.Status}}'
    done(state['903'])
if args[0]=='exec':
    if args==['exec','b'*64,'/usr/local/bin/jz-node','--version']:
        assert state['903']=='running'
        done(state.get('runtime_version','JZ-Speed-Cloud-Node/0.1.1'))
    assert args==['exec','b'*64,'/usr/local/bin/jz-node','health','--config','/etc/jznode-rust/config.json']
    done(code=1 if state.get('health_failure') else 0)
if args[0]=='logs':
    assert args==['logs','--tail','100','b'*64]
    done('synthetic_docker_log')
if args[0]=='update':
    assert args[-1]=='b'*64 and args[1].startswith('--restart=')
    state['policy']=args[1].split('=',1)[1]
    done()
if args[0]=='rename':
    assert args[1]=='b'*64
    state['container_name']=args[2]
    if state.pop('rename_applies_then_fails',False): done(code=1)
    done()
if args[0]=='start':
    assert args==['start','b'*64]
    state['903']='running'
elif args[0] in ('stop','restart'):
    assert args[1:]==['--time','45','b'*64]
    state['903']='exited' if args[0]=='stop' else 'running'
else: raise AssertionError('unexpected_command')
done()
'''

UNIT = '''[Unit]
Description=JZ Rust node
After=network-online.target
Wants=network-online.target
[Service]
Type=simple
User=root
Group=root
UMask=0077
ExecStart=/opt/jznode-rust/nodes/{id}/current/jz-node run --config /etc/jznode-rust/{id}/config.json
Environment=SSL_CERT_FILE=/opt/jznode-rust/nodes/{id}/current/ca-certificates.crt
Restart=on-failure
RestartSec=3
KillSignal=SIGTERM
TimeoutStopSec=45
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
RuntimeDirectory=jznode-rust
RuntimeDirectoryMode=0700
RuntimeDirectoryPreserve=yes
ReadWritePaths=/run/jznode-rust
StandardOutput=journal
StandardError=journal
[Install]
WantedBy=multi-user.target
'''


class Harness:
    def __init__(self, args):
        self.args = args
        self.output = args.output
        self.result = {'status': 'failed', 'checks': [], 'mock_systemd': True, 'mock_docker': True,
                       'mock_download': True, 'real_node_install_tested': False, 'cleanup_completed': False}
        self.roots, self.files = {}, {}
        self.sock = None
        self.state = self.output / 'backend-state.json'
        self.calls = self.output / 'backend-calls.jsonl'
        self.env = dict(os.environ, SR_MANAGER_BACKEND=str(self.output / 'backend.py'),
                        SR_MANAGER_STATE=str(self.state), SR_MANAGER_CALLS=str(self.calls),
                        SR_MANAGER_NEXT_SCRIPT=str(self.output / 'manager-next.sh'),
                        TERM='xterm-256color')
        self.env.pop('NO_COLOR', None)
        self.secret = 'synthetic-config-content-private'
        self.menu_count = 0

    def check(self, name, condition=True):
        require(condition, name)
        self.result['checks'].append({'name': name, 'status': 'passed'})

    def remember(self):
        for path in (REGISTRY,):
            if present(path):
                safe(path, directory=True)
                require(path not in self.roots or self.roots[path] == identity(path), 'registry_identity_changed')
                self.roots[path] = identity(path)
        if present(COMMAND):
            self.files[COMMAND] = identity(COMMAND)

    def execute(self, arguments, success=True):
        completed = subprocess.run(['/bin/bash', '--noprofile', '--norc', '-c', WRAPPER,
                                    'manager-fixture', str(self.args.script), *arguments],
                                   input=b'', stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   env=self.env, timeout=80, check=False)
        self.remember()
        require((completed.returncode == 0) == success, 'command_exit_' + '_'.join(arguments))
        output = completed.stdout + completed.stderr
        require(self.secret.encode() not in output, 'configuration_leaked')
        return output.decode('utf-8')

    def patch_state(self, **values):
        state = json.loads(self.state.read_text())
        state.update(values)
        self.state.write_text(json.dumps(state))

    def state_value(self, key):
        return json.loads(self.state.read_text())[key]

    def next_manager(self, name):
        path = self.output / 'manager-next.sh'
        safe(path)
        path.write_bytes(self.args.script.read_bytes()
                         + ('\n# Synthetic manager update ' + name + '.\n').encode())

    def registered_update(self, old):
        return (identity(COMMAND) != old[0] and sha(COMMAND) != old[1]
                and COMMAND.read_bytes() == (self.output / 'manager-next.sh').read_bytes()
                and (REGISTRY / 'managed').read_text().splitlines() == ['srnodes-manager-v1', sha(COMMAND)]
                and stat.S_IMODE(COMMAND.stat().st_mode) == 0o700)

    def readonly_timeout_probe(self, kind):
        probe_path = self.output / ('slow-' + kind + '-probe.json')
        flag = 'SR_MANAGER_SLOW_DIGEST' if kind == 'digest' else 'SR_MANAGER_SLOW_QUERY'
        environment = dict(self.env, **{flag: '1', 'SR_MANAGER_PROBE': str(probe_path)})
        started = time.monotonic()
        transcript = self.menu([('请输入选项：', b'0\n')], env=environment)
        elapsed = time.monotonic() - started
        probe = json.loads(probe_path.read_text())
        processes = [probe, *probe['timeout_ancestors']]
        try:
            stopped = all(process_stopped(item) for item in processes)
            released = False
            try:
                with (CONFIG / 'deploy.lock').open('a') as lock:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    released = True
            except BlockingIOError:
                pass
            ancestors = probe['timeout_ancestors']
            outer = [item for item in ancestors if '--menu-snapshot' in item['command']]
            inner = [item for item in ancestors if str(self.output / 'backend.py') in item['command']]
            shared_group = (len(outer) == 1 and outer[0]['pid'] == probe['pgid']
                            and all(item['pgid'] == probe['pgid'] for item in ancestors))
            foreground = len(inner) == 1 and '--foreground' in inner[0]['command']
            key = 'readonly_timeout_probe' if kind == 'digest' else 'readonly_backend_timeout_probe'
            self.result[key] = {
                'elapsed_seconds': round(elapsed, 3), 'term_ignored': probe['ignores_term'],
                'processes_stopped': stopped, 'deployment_lock_released': released,
                'real_gnu_timeout': True, 'shared_process_group': shared_group,
                'inner_timeout_foreground': foreground, 'probe': probe_path.name}
            self.check('real_timeout_kills_term_ignoring_' + kind + '_and_releases_lock',
                       stopped and released and probe['ignores_term'] and shared_group
                       and (kind == 'digest' or foreground)
                       and 3 <= elapsed < 7 and '查询超时或失败' in transcript)
        finally:
            # A regressed process-group boundary must not leak the test probe.
            # Only terminate the exact PID/starttime identities recorded above.
            for item in processes:
                if not process_stopped(item):
                    try:
                        os.kill(item['pid'], signal.SIGKILL)
                    except ProcessLookupError:
                        pass

    def menu(self, steps, interrupt=None, expected=0, env=None):
        self.menu_count += 1
        name = 'pty-' + str(self.menu_count).zfill(2)
        evidence = {'name': name, 'interrupt': interrupt, 'expected_exit': expected,
                    'actual_exit': None, 'interrupted': False, 'phase': 'starting',
                    'transcript': name + '.txt'}
        self.result.setdefault('pty_sessions', []).append(evidence)
        gate_read, gate_write = os.pipe()
        pid, fd = pty.fork()
        if pid == 0:
            os.close(gate_write)
            ready = os.read(gate_read, 1)
            os.close(gate_read)
            if ready != b'1':
                os._exit(1)
            os.execve('/bin/bash', ['/bin/bash', '--noprofile', '--norc', '-c', WRAPPER,
                                   'manager-fixture', str(self.args.script)], self.env if env is None else env)
        os.close(gate_read)
        initial_terminal = termios.tcgetattr(fd)
        os.write(gate_write, b'1')
        os.close(gate_write)
        output = bytearray()
        transcript = bytearray()
        interrupted = False
        input_helpers = {}
        evidence['manager_pid'] = pid
        try:
            for prompt_index, (marker, answer) in enumerate(steps):
                evidence.update(phase='waiting_prompt', prompt_index=prompt_index, prompt=marker)
                deadline = time.monotonic() + 15
                # Wait for the ASCII Readline prompt after the Chinese label,
                # not merely the label printed before Readline owns the TTY.
                while (marker.encode() not in output or
                       b'> ' not in output[output.index(marker.encode()) + len(marker.encode()):]):
                    require(time.monotonic() < deadline, 'pty_prompt_timeout')
                    if select.select([fd], [], [], 0.2)[0]:
                        chunk = os.read(fd, 65536)
                        output.extend(chunk)
                        transcript.extend(chunk)
                children = (Path('/proc') / str(pid) / 'task' / str(pid) / 'children').read_text().split()
                require(len(children) == 1, 'pty_input_has_one_readonly_helper')
                for child_pid in children:
                    fields = (Path('/proc') / child_pid / 'stat').read_text().split(') ', 1)[1].split()
                    input_helpers[child_pid] = {'pid': int(child_pid), 'starttime': fields[19]}
                evidence['input_helpers'] = list(input_helpers.values())
                if answer is None:
                    os.kill(pid, signal.SIGTERM)
                    evidence['input_parent_term_sent'] = True
                elif answer == 'group_term':
                    os.killpg(pid, signal.SIGTERM)
                    evidence['input_group_term_sent'] = True
                else:
                    os.write(fd, answer)
                output.clear()
            deadline = time.monotonic() + 15
            evidence['phase'] = 'waiting_exit'
            while True:
                child, status = os.waitpid(pid, os.WNOHANG)
                if child:
                    while select.select([fd], [], [], 0)[0]:
                        try:
                            chunk = os.read(fd, 65536)
                        except OSError:
                            break
                        if not chunk:
                            break
                        transcript.extend(chunk)
                    evidence['actual_exit'] = os.waitstatus_to_exitcode(status)
                    evidence['phase'] = 'checking_exit'
                    require(evidence['actual_exit'] == expected, 'pty_exit_status')
                    require(not interrupt or interrupted, 'pty_interrupt_reached')
                    require(not interrupt or b'synthetic_batch_cancelled' in transcript,
                            'pty_child_cancellation_observed')
                    require(self.secret.encode() not in transcript, 'menu_configuration_leaked')
                    evidence['input_helpers_stopped'] = all(process_stopped(item) for item in input_helpers.values())
                    require(evidence['input_helpers_stopped'], 'pty_input_helper_not_stopped')
                    evidence['terminal_restored'] = termios.tcgetattr(fd) == initial_terminal
                    require(evidence['terminal_restored'], 'menu_terminal_state_not_restored')
                    evidence['phase'] = 'passed'
                    return bytes(transcript).decode('utf-8')
                require(time.monotonic() < deadline, 'pty_exit_timeout')
                if select.select([fd], [], [], 0.2)[0]:
                    try:
                        chunk = os.read(fd, 65536)
                        output.extend(chunk)
                        transcript.extend(chunk)
                    except OSError:
                        pass
                if interrupt and not interrupted and b'synthetic_batch_waiting' in output:
                    if interrupt == 'ctrl_c':
                        os.write(fd, b'\x03')
                    else:
                        os.kill(pid, signal.SIGTERM)
                    interrupted = True
                    evidence['interrupted'] = True
        except BaseException as error:
            evidence['failure_type'] = type(error).__name__
            if isinstance(error, Failure):
                evidence['failure_code'] = str(error)
            raise
        finally:
            evidence['child_cancellation_observed'] = b'synthetic_batch_cancelled' in transcript
            try:
                self.remember()
                try:
                    state = json.loads(self.state.read_text())
                    evidence['installer_process'] = state.get('installer_process')
                    evidence['installer_continued'] = state.get('installer_continued')
                except (OSError, ValueError) as error:
                    evidence['backend_state_error'] = type(error).__name__
                write(self.output / evidence['transcript'],
                      bytes(transcript).replace(self.secret.encode(), b'[redacted]'))
                write(self.output / (name + '.json'), json.dumps(evidence, indent=2))
            finally:
                os.close(fd)
                try:
                    os.kill(pid, 15)
                    os.waitpid(pid, 0)
                except ProcessLookupError:
                    pass
                except ChildProcessError:
                    pass

    def setup(self):
        for path in (CONFIG, PROGRAM, REGISTRY, COMMAND, SOCKET):
            require(not present(path), 'fresh_environment_required')
        for node in NODE_IDS[:2]:
            require(not present(UNIT_ROOT / ('jznode-rust-' + str(node) + '.service')), 'unit_exists')
        for path in (Path('/usr/local/bin'), Path('/usr/local/lib'), UNIT_ROOT, Path('/root')):
            safe(path, directory=True)
        for command in ('systemctl', 'docker', 'journalctl'):
            require(shutil.which(command) is not None, 'missing_fixture_dependency_' + command)
        write(self.output / 'backend.py', BACKEND)
        write(self.output / 'manager-next.sh', self.args.script.read_bytes()
              + b'\n# Synthetic manager update receipt, no runtime changes.\n')
        write(self.state, json.dumps({'901': 'active', '902': 'active', '903': 'running'}))
        self.check('empty_list', '尚未安装' in self.execute(['列表']))
        write(COMMAND, 'unmanaged command\n', 0o700)
        original = COMMAND.read_bytes()
        self.execute(['--check-register'], success=False)
        self.check('unmanaged_command_preserved', COMMAND.read_bytes() == original)
        COMMAND.unlink()
        self.files.pop(COMMAND, None)
        self.execute(['--check-register'])
        self.check('registration_precheck_readonly', not present(COMMAND) and not present(REGISTRY))
        self.execute(['--register'])
        self.check('registered_private_command', sha(COMMAND) == sha(self.args.script)
                   and stat.S_IMODE(COMMAND.stat().st_mode) == 0o700)
        self.execute(['--register'])
        self.check('registration_idempotent', sha(COMMAND) == sha(self.args.script))
        with COMMAND.open('ab') as output:
            output.write(b'\n# changed\n')
        self.execute(['--check-register'], success=False)
        self.check('modified_command_not_overwritten', sha(COMMAND) != sha(self.args.script))
        COMMAND.write_bytes(self.args.script.read_bytes())
        self.execute(['--register'])
        self.menu([('请输入选项：', b'0\n')])
        self.check('chinese_menu_quit')
        self.menu([('请输入选项：', b'\x04')])
        self.check('chinese_menu_eof')
        self.execute([], success=False)
        self.check('non_terminal_menu_rejected')
        for path in (CONFIG, PROGRAM):
            path.mkdir(mode=0o700)
            self.roots[path] = identity(path)
        (PROGRAM / 'nodes').mkdir(mode=0o700)
        write(CONFIG / 'deploy.lock', '')
        for node in NODE_IDS:
            folder = CONFIG / str(node)
            folder.mkdir(mode=0o700)
            write(folder / 'config.json', self.secret + str(node))
            mode = 'docker' if node == 903 else 'program'
            write(folder / 'managed', '\n'.join(['jznode-rust-managed-v1', str(node), SITE_SHA,
                                                mode, sha(folder / 'config.json')]) + '\n')
            if node != 903:
                node_dir = PROGRAM / 'nodes' / str(node)
                node_dir.mkdir(mode=0o700)
                (node_dir / 'releases').mkdir(mode=0o700)
                binary = b'#!/bin/sh\nexit 0\n'
                binary_sha = hashlib.sha256(binary).hexdigest()
                release = node_dir / 'releases' / binary_sha
                release.mkdir(mode=0o700)
                write(release / 'jz-node', binary, 0o700)
                write(release / 'ca-certificates.crt', 'synthetic certificate')
                (node_dir / 'current').symlink_to('releases/' + binary_sha)
                unit = UNIT_ROOT / ('jznode-rust-' + str(node) + '.service')
                write(unit, UNIT.format(id=node))
                self.files[unit] = identity(unit)
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.bind(str(SOCKET))
        self.files[SOCKET] = identity(SOCKET)

    def confirmation_input_checks(self):
        select_node = [('请输入选项：', b'1\n'), ('请输入节点 ID', b'901\n')]
        confirm = '[Y/n]（回车执行）：'
        for answer, name in ((b'\n', 'enter'), (b'y\n', 'lower_y'), (b'Y\n', 'upper_y'),
                             (b'yes\n', 'lower_yes'), (b'YES\n', 'upper_yes')):
            self.menu(select_node + [('请输入选项：', b'4\n'), (confirm, answer),
                                     ('请输入选项：', b'0\n')])
            self.check('confirmation_' + name + '_stops_selected_node',
                       self.state_value('901') == 'inactive' and self.state_value('902') == 'active')
            self.execute(['启动', '901'])
        for answer, name in ((b'n\n', 'lower_n'), (b'N\n', 'upper_n'),
                             (b'no\n', 'lower_no'), (b'NO\n', 'upper_no')):
            self.menu(select_node + [('请输入选项：', b'4\n'), (confirm, answer),
                                     ('请输入选项：', b'0\n')])
            self.check('confirmation_' + name + '_cancels', self.state_value('901') == 'active')
        for answer, name in ((b'wrong\n', 'invalid_ascii'), ('确认\n'.encode(), 'invalid_utf8'),
                             (b'y\t\n', 'literal_tab')):
            transcript = self.menu(select_node + [('请输入选项：', b'4\n'), (confirm, answer),
                                                   (confirm, b'n\n'), ('请输入选项：', b'0\n')])
            self.check('confirmation_' + name + '_reprompts_without_action',
                       '请输入 Y 或 N；直接回车执行。' in transcript
                       and self.state_value('901') == 'active')
        transcript = self.menu([('请输入选项：', b'10\x7f\n'),
                                ('请输入节点 ID', b'91\x1b[D0\n'),
                                ('请输入选项：', b'4x\x7f\n'),
                                (confirm, b'yx\x7f\n'), ('请输入选项：', b'bad\x150\n')])
        self.check('readline_arrows_backspace_and_clear_line',
                   '已选择节点 901。' in transcript and self.state_value('901') == 'inactive')
        self.execute(['启动', '901'])
        transcript = self.menu([('请输入选项：', b'0\t\n'), ('请输入选项：', b'0\n')])
        self.check('menu_literal_tab_remains_invalid', '选项无效' in transcript)
        for choice, name in ((b'4\n', 'stop'), (b'5\n', 'restart'),
                             (b'11\n', 'uninstall_node'), (b'10\n', 'update'),
                             (b'12\n', 'purge_all')):
            for answer, signal_name, expected in ((b'\x04', 'eof', 0), (b'\x03', 'ctrl_c', 130),
                                                  (None, 'parent_term', 143),
                                                  ('group_term', 'group_term', 143),
                                                  (b'x' * 65 + b'\n\n', 'too_long', 1)):
                before_calls = len(self.calls.read_text().splitlines())
                before_files = {path: (identity(path), sha(path)) for path in
                                (COMMAND, CONFIG / '901/config.json', CONFIG / '901/managed',
                                 UNIT_ROOT / 'jznode-rust-901.service')}
                self.menu(select_node + [('请输入选项：', choice), (confirm, answer)], expected=expected)
                calls = [json.loads(line) for line in self.calls.read_text().splitlines()[before_calls:]]
                self.check('confirmation_' + name + '_' + signal_name + '_never_executes',
                           all(present(path) and (identity(path), sha(path)) == saved
                               for path, saved in before_files.items())
                           and self.state_value('901') == 'active' and self.state_value('902') == 'active'
                           and self.state_value('903') == 'running'
                           and not any(value in call for call in calls for value in
                                       ('start', 'stop', 'restart', 'enable', 'disable', 'rename', 'rm', 'curl', 'install')))

    def run(self):
        self.setup()
        self.check('list_three_nodes', all(str(node) in self.execute(['列表']) for node in NODE_IDS))
        details = self.execute(['详情', '901'])
        self.check('program_details_runtime_version_and_private_path',
                   '节点 901 | 独立程序 | 运行中 | 自启动：是' in details
                   and 'SR 程序版本：0.1.1' in details
                   and '配置位置：/etc/jznode-rust/901/config.json' in details
                   and '\x1b[' not in details)
        details = self.execute(['详情', '903'])
        self.check('docker_details_live_version', 'Docker 容器 | 运行中' in details
                   and 'SR 程序版本：0.1.1' in details)
        self.patch_state(**{'903': 'exited'})
        before_calls = len(self.calls.read_text().splitlines())
        details = self.execute(['详情', '903'])
        calls = [json.loads(line) for line in self.calls.read_text().splitlines()[before_calls:]]
        self.check('stopped_docker_version_does_not_start_or_exec',
                   '未运行，暂不可读取' in details
                   and not any('exec' in call or 'start' in call or 'run' in call for call in calls))
        self.patch_state(**{'903': 'running', 'runtime_version': self.secret + '\x1b[2J'})
        self.check('unexpected_runtime_version_not_echoed',
                   'SR 程序版本：未知' in self.execute(['详情', '901'])
                   and 'SR 程序版本：未知' in self.execute(['详情', '903']))
        self.patch_state(runtime_version='JZ-Speed-Cloud-Node/0.1.1', enabled_failure=True)
        self.check('enabled_query_failure_is_unknown', '自启动：未知' in self.execute(['详情', '901']))
        self.patch_state(enabled_failure=False)
        transcript = self.menu([('请输入选项：', b'0\n')])
        self.check('grouped_colored_menu_and_overview',
                   all(label in transcript for label in ('SR 管理脚本 v0.1.8', '节点操作', '安装与更新', '卸载', '节点列表',
                                                         '10. 更新程序', '自启：是',
                                                         '/etc/jznode-rust/901/config.json'))
                   and '13.' not in transcript and '\x1b[1;36m' in transcript)
        options = re.findall(r'^ {1,2}([0-9]+)\. ([^\r\n]+)', transcript, re.MULTILINE)
        self.check('menu_exit_first_then_single_column_numeric_order_and_mapping', options == [
            ('0', '退出'),
            ('1', '查看节点列表 / 选择节点'), ('2', '查看节点状态与详情'),
            ('3', '启动节点'), ('4', '停止节点'), ('5', '重启节点'), ('6', '查看最近日志'),
            ('7', '新增独立程序节点'), ('8', '新增 Docker 节点'), ('9', '批量添加节点'),
            ('10', '更新程序'), ('11', '卸载当前节点（保留配置和日志）'),
            ('12', '完整卸载所有节点和 SR')])
        for name, environment in (('no_color', dict(self.env, NO_COLOR='1')),
                                  ('dumb_terminal', dict(self.env, TERM='dumb'))):
            transcript = self.menu([('请输入选项：', b'0\n')], env=environment)
            self.check(name + '_plain_text_menu', not re.search(r'\x1b\[[0-9;]*m', transcript))
        self.patch_state(read_failure='--property=ActiveState')
        transcript = self.menu([('请输入选项：', b'0\n')])
        self.check('failed_state_query_overview_is_unknown',
                   '901  [状态未知' in transcript and '901  [已停止]  独立程序' not in transcript)
        self.patch_state(read_failure=None, slow_queries=True)
        started = time.monotonic()
        transcript = self.menu([('请输入选项：', b'0\n')])
        elapsed = time.monotonic() - started
        self.check('overview_shared_query_budget', elapsed < 7
                   and ('其余节点或状态尚未读取' in transcript or '查询超时或失败' in transcript))
        self.patch_state(slow_queries=False)
        self.readonly_timeout_probe('digest')
        self.readonly_timeout_probe('backend')
        self.check('program_health_status', '健康检查通过' in self.execute(['状态', '901']))
        before_calls = len(self.calls.read_text().splitlines())
        self.env['readonly_query'] = '1'
        try:
            self.execute(['停止', '901'])
        finally:
            self.env.pop('readonly_query')
        calls = [json.loads(line) for line in self.calls.read_text().splitlines()[before_calls:]]
        self.check('write_timeout_not_changed_by_inherited_readonly_flag',
                   calls and all('--foreground' not in call for call in calls))
        self.check('program_stop_only_selected', self.state_value('901') == 'inactive' and self.state_value('902') == 'active')
        self.execute(['启动', '901'])
        self.execute(['重启', '901'])
        self.check('program_start_restart_health', self.state_value('901') == 'active')
        self.check('program_logs', 'synthetic_log' in self.execute(['日志', '901']))
        self.execute(['停止', '903'])
        self.check('docker_stop_by_immutable_id', self.state_value('903') == 'exited')
        self.execute(['启动', '903'])
        self.execute(['重启', '903'])
        self.check('docker_start_restart_health', '健康检查通过' in self.execute(['状态', '903']))
        self.check('docker_logs', 'synthetic_docker_log' in self.execute(['日志', '903']))
        self.patch_state(wrong_container=True)
        self.execute(['停止', '903'], success=False)
        self.check('wrong_container_preserved', self.state_value('903') == 'running')
        self.patch_state(wrong_container=False, drop_in=True)
        self.execute(['停止', '901'], success=False)
        self.check('drop_in_rejected', self.state_value('901') == 'active')
        self.patch_state(drop_in=False, read_failure='--property=DropInPaths')
        self.execute(['停止', '901'], success=False)
        self.check('service_read_failure_rejected', self.state_value('901') == 'active')
        self.patch_state(read_failure='--property=ActiveState')
        self.check('state_read_failure_not_stopped', '已停止' not in self.execute(['状态', '901'], success=False))
        self.patch_state(read_failure=None, health_failure=True)
        self.check('unhealthy_not_healthy', '健康检查未通过' in self.execute(['状态', '901'], success=False))
        self.patch_state(health_failure=False)
        config = CONFIG / '901/config.json'
        original = config.read_bytes()
        config.write_bytes(original + b'changed')
        self.execute(['停止', '901'], success=False)
        self.check('changed_configuration_rejected', self.state_value('901') == 'active')
        config.write_bytes(original)
        with (CONFIG / 'deploy.lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.execute(['停止', '901'], success=False)
            self.check('busy_deployment_lock_rejected', self.state_value('901') == 'active')
        self.execute(['停止', '../901'], success=False)
        self.check('invalid_node_id_rejected')
        self.confirmation_input_checks()
        self.menu([('请输入选项：', b'1\n'), ('请输入节点 ID', b'901\n'),
                   ('请输入选项：', b'4\n'), ('[Y/n]（回车执行）：', b'n\n'), ('请输入选项：', b'0\n')])
        self.check('interactive_stop_cancel_preserved', self.state_value('901') == 'active')
        self.menu([('请输入选项：', b'7\n'), ('请输入选项：', b'0\n')])
        self.check('download_fallback_install_program', self.state_value('installer_args') == ['program'])
        for choice, mode in ((b'1\n', 'program'), (b'2\n', 'docker')):
            self.patch_state(installer_args=[])
            self.menu([('请输入选项：', b'9\n'), ('请选择部署模式：', choice),
                       ('请输入选项：', b'0\n')])
            self.check('batch_menu_' + mode,
                       self.state_value('installer_args') == [mode, '--batch-add'])
        for choice, name in ((b'\n', 'cancel'), (b'3\n', 'invalid')):
            self.patch_state(installer_args=[])
            self.menu([('请输入选项：', b'9\n'), ('请选择部署模式：', choice),
                       ('请输入选项：', b'0\n')])
            self.check('batch_menu_' + name + '_does_not_install', self.state_value('installer_args') == [])
        for kind, expected in (('ctrl_c', 130), ('parent_term', 143)):
            self.patch_state(batch_wait=True, installer_continued=False, installer_args=[])
            self.menu([('请输入选项：', b'9\n'), ('请选择部署模式：', b'1\n')],
                      interrupt=kind, expected=expected)
            self.check('batch_menu_' + kind + '_stops_child', not self.state_value('installer_continued'))
        self.patch_state(batch_wait=False)
        self.patch_state(download='fail', installer_args=[])
        self.menu([('请输入选项：', b'7\n'), ('请输入选项：', b'0\n')])
        self.check('failed_download_never_executes', self.state_value('installer_args') == [])
        self.patch_state(download=None)
        self.next_manager('program-update')
        old_command = (identity(COMMAND), sha(COMMAND))
        configs_before = {str(node): (CONFIG / str(node) / 'config.json').read_bytes() for node in NODE_IDS}
        transcript = self.menu([('请输入选项：', b'1\n'), ('请输入节点 ID', b'901\n'),
                                ('请输入选项：', b'10\n'), ('[Y/n]（回车执行）：', b'\n')])
        self.check('update_reuses_node_without_credentials', self.state_value('installer_args') == ['program', '--node-id', '901'])
        self.check('selected_program_update_registers_new_manager_and_exits',
                   self.registered_update(old_command) and '程序更新完成。请重新输入 SR' in transcript
                   and all((CONFIG / node / 'config.json').read_bytes() == data
                           for node, data in configs_before.items())
                   and self.state_value('902') == 'active' and self.state_value('903') == 'running')
        self.patch_state(installer_args=[])
        transcript = self.menu([('请输入选项：', b'1\n'), ('请输入节点 ID', b'901\n'),
                                ('请输入选项：', b'10\n'), ('[Y/n]（回车执行）：', b'n\n'),
                                ('请输入选项：', b'0\n')])
        self.check('program_update_confirmation_explains_installer_effect',
                   '目标版本：官方当前发布版' in transcript
                   and '更新后会启动当前节点并启用自启动；配置保留，其他节点不变。' in transcript
                   and 'SR 程序版本：0.1.1' in transcript
                   and self.state_value('installer_args') == [])
        self.next_manager('docker-update')
        old_command = (identity(COMMAND), sha(COMMAND))
        transcript = self.menu([('请输入选项：', b'1\n'), ('请输入节点 ID', b'903\n'),
                                ('请输入选项：', b'10\n'), ('[Y/n]（回车执行）：', b'\n')])
        self.check('docker_update_reuses_node_without_credentials',
                   self.state_value('installer_args') == ['docker', '--node-id', '903'])
        self.check('selected_docker_update_registers_new_manager_and_exits',
                   self.registered_update(old_command) and '程序更新完成。请重新输入 SR' in transcript
                   and all((CONFIG / node / 'config.json').read_bytes() == data
                           for node, data in configs_before.items())
                   and self.state_value('901') == 'active' and self.state_value('902') == 'active')
        self.patch_state(installer_args=[])
        before_calls = len(self.calls.read_text().splitlines())
        self.menu([('请输入选项：', b'10\n'), ('[Y/n]（回车执行）：', b'n\n'),
                   ('请输入选项：', b'0\n')])
        calls = [json.loads(line) for line in self.calls.read_text().splitlines()[before_calls:]]
        self.check('manager_update_cancel_does_not_download_or_install',
                   self.state_value('installer_args') == [] and not any(call[0] == 'curl' for call in calls))
        for setting, failure_name in (({'download': 'fail'}, 'download'), ({'installer_fail': True}, 'installer')):
            self.patch_state(installer_args=[], **setting)
            transcript = self.menu([('请输入选项：', b'10\n'), ('[Y/n]（回车执行）：', b'\n'),
                                    ('请输入选项：', b'0\n')])
            self.check('manager_update_' + failure_name + '_failure_not_success',
                       '程序更新完成。' not in transcript)
            self.patch_state(download=None, installer_fail=False)
        for action, steps in (
                ('program_update', [('请输入选项：', b'1\n'), ('请输入节点 ID', b'901\n'),
                                    ('请输入选项：', b'10\n'), ('[Y/n]（回车执行）：', b'\n')]),
                ('manager_update', [('请输入选项：', b'10\n'), ('[Y/n]（回车执行）：', b'\n')])):
            for kind, expected in (('ctrl_c', 130), ('parent_term', 143)):
                self.patch_state(deployment_wait=True, installer_continued=False, installer_args=[])
                self.menu(steps, interrupt=kind, expected=expected)
                self.check(action + '_' + kind + '_stops_child', not self.state_value('installer_continued'))
        self.patch_state(deployment_wait=False, installer_args=[])
        self.next_manager('unselected-update')
        configs_before = {str(node): (CONFIG / str(node) / 'config.json').read_bytes() for node in NODE_IDS}
        old_command = (identity(COMMAND), sha(COMMAND))
        before_calls = len(self.calls.read_text().splitlines())
        transcript = self.menu([('请输入选项：', b'10\n'), ('[Y/n]（回车执行）：', b'\n')])
        calls = [json.loads(line) for line in self.calls.read_text().splitlines()[before_calls:]]
        self.check('unselected_update_uses_all_nodes_entry_and_exits_old_menu',
                   self.state_value('installer_args') == ['--update-all']
                   and '程序更新完成。请重新输入 SR' in transcript
                   and '当前未选择节点，本次更新全部已安装的受管节点' in transcript
                   and '保留各节点的运行/停止、自启动或重启策略以及配置' in transcript
                   and all((CONFIG / node / 'config.json').read_bytes() == data
                           for node, data in configs_before.items())
                   and self.state_value('901') == 'active' and self.state_value('902') == 'active'
                   and self.state_value('903') == 'running'
                   and not any(value in call for call in calls
                               for value in ('start', 'stop', 'restart', 'enable', 'disable', 'rename')))
        self.check('manager_update_replaces_registered_script_atomically', self.registered_update(old_command))
        self.check('no_download_directory_left', not list(Path('/root').glob('srnodes-manager.*')))
        self.execute(['卸载节点', '901'], success=False)
        self.check('uninstall_requires_confirmation', self.state_value('901') == 'active')
        unit = UNIT_ROOT / 'jznode-rust-901.service'
        unit_body = unit.read_bytes()
        self.patch_state(reload_fail_once=True)
        output = self.execute(['卸载节点', '901', '确认'], success=False)
        self.files[unit] = identity(unit)
        self.check('program_uninstall_failure_restores_registered_instance', '已复核恢复' in output
                   and unit.read_bytes() == unit_body and (PROGRAM / 'nodes/901/current').is_symlink()
                   and self.state_value('901') == 'active' and self.state_value('902') == 'active')
        self.patch_state(replace_unit_on_stop=True)
        output = self.execute(['卸载节点', '901', '确认'], success=False)
        self.files[unit] = identity(unit)
        self.check('changed_unit_not_reenabled_or_restarted', '自动恢复失败' in output
                   and unit.read_text() == 'synthetic replaced unit\n' and self.state_value('901') == 'inactive')
        unit.write_bytes(unit_body)
        self.patch_state(**{'901': 'active', 'enabled': True})
        self.patch_state(rename_applies_then_fails=True)
        output = self.execute(['卸载节点', '903', '确认'], success=False)
        self.check('docker_failed_rename_restores_actual_name_and_policy', '已复核恢复' in output
                   and self.state_value('container_name') == 'jznode-903'
                   and self.state_value('policy') == 'unless-stopped' and self.state_value('903') == 'running')
        self.menu([('请输入选项：', b'1\n'), ('请输入节点 ID', b'901\n'),
                   ('请输入选项：', b'11\n'), ('[Y/n]（回车执行）：', b'\n'), ('请输入选项：', b'0\n')])
        removed_unit = UNIT_ROOT / 'jznode-rust-901.service'
        self.check('program_uninstall_preserves_configuration_and_second_node', not present(removed_unit)
                   and not present(PROGRAM / 'nodes/901/current')
                   and (CONFIG / '901/config.json').read_bytes() == original
                   and self.state_value('902') == 'active')
        self.files.pop(removed_unit)
        self.check('uninstalled_program_status', '已卸载，配置已保留' in self.execute(['状态', '901']))
        self.menu([('请输入选项：', b'1\n'), ('请输入节点 ID', b'901\n'),
                   ('请输入选项：', b'10\n'), ('[Y/n]（回车执行）：', b'\n')])
        self.check('uninstalled_node_reinstall_uses_saved_identity', self.state_value('installer_args') == ['program', '--node-id', '901'])
        self.execute(['卸载节点', '903', '确认'])
        self.check('docker_uninstall_retains_stopped_backup', self.state_value('903') == 'exited'
                   and self.state_value('policy') == 'no'
                   and self.state_value('container_name').startswith('jznode-903-backup-uninstall.'))
        self.check('uninstalled_docker_status', '已卸载，配置已保留' in self.execute(['状态', '903']))
        self.check('uninstalled_node_list', '已卸载，配置已保留' in self.execute(['列表']))
        self.execute(['卸载管理命令'], success=False)
        self.check('manager_uninstall_requires_confirmation', present(COMMAND))
        before_calls = len(self.calls.read_text().splitlines())
        self.menu([('请输入选项：', b'12\n'), ('[Y/n]（回车执行）：', b'n\n'),
                   ('请输入选项：', b'0\n')])
        calls = [json.loads(line) for line in self.calls.read_text().splitlines()[before_calls:]]
        self.check('purge_menu_cancel_preserves_manager_and_nodes', present(COMMAND)
                   and self.state_value('902') == 'active'
                   and (CONFIG / '902/config.json').exists()
                   and not any(value in call for call in calls for value in
                               ('stop', 'disable', 'rename', 'rm', 'curl', 'install')))
        self.execute(['卸载管理命令', '确认'])
        self.files.pop(COMMAND)
        self.check('manager_uninstall_preserves_nodes', not present(COMMAND) and not present(REGISTRY / 'managed')
                   and self.state_value('902') == 'active' and (CONFIG / '902/config.json').exists())
        self.execute(['--register'])
        self.check('manager_reinstall_after_uninstall', sha(COMMAND) == sha(self.args.script))
        self.execute(['卸载管理命令', '确认'])
        self.files.pop(COMMAND)
        self.check('manager_uninstall_cli_confirmation_remains_compatible', not present(COMMAND)
                   and self.state_value('902') == 'active')
        self.execute(['--register'])
        self.result['status'] = 'passed'

    def cleanup(self):
        if self.sock:
            self.sock.close()
        errors = []
        for path, expected in reversed(list(self.files.items())):
            try:
                require(present(path) and identity(path) == expected, 'file_cleanup_identity')
                path.unlink()
            except Exception:
                errors.append('file_cleanup')
        for path, expected in reversed(list(self.roots.items())):
            try:
                require(identity(path) == expected and not path.is_symlink(), 'root_cleanup_identity')
                shutil.rmtree(path)
            except Exception:
                errors.append('directory_cleanup')
        self.result['cleanup_completed'] = not errors
        self.result['cleanup_errors'] = errors
        if errors:
            self.result['status'] = 'failed'


def main():
    os.umask(0o077)
    harness = None
    result = {'status': 'failed', 'failure_code': 'initialization'}
    try:
        parser = argparse.ArgumentParser(allow_abbrev=False)
        for name in ('script', 'fixture', 'output'):
            parser.add_argument('--' + name, type=Path, required=True)
        args = parser.parse_args()
        require(sys.platform == 'linux' and os.geteuid() == 0 and os.uname().machine == 'x86_64', 'linux_root_required')
        safe(args.script)
        safe(args.fixture)
        spec = importlib.util.spec_from_file_location('sr_manager_isolation', args.fixture)
        require(spec is not None and spec.loader is not None, 'fixture_import')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        module.Fixture.isolation(Probe())
        require(args.output.is_absolute() and '..' not in args.output.parts and not present(args.output), 'new_output_required')
        safe(args.output.parent, directory=True)
        args.output.mkdir(mode=0o700)
        harness = Harness(args)
        harness.run()
    except BaseException as error:
        result = harness.result if harness else result
        result.update(status='failed', failure_type=type(error).__name__)
        if isinstance(error, Failure):
            result['failure_code'] = str(error)
    finally:
        if harness:
            harness.cleanup()
            result = harness.result
            (harness.output / 'result.json').write_text(json.dumps(result, indent=2))
        print(json.dumps({'status': result['status'], 'checks': len(result.get('checks', [])),
                          'mock_systemd': True, 'mock_docker': True}))
    return 0 if result['status'] == 'passed' else 1


if __name__ == '__main__':
    sys.exit(main())
