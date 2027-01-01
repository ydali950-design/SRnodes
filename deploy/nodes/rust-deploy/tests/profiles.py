"""Private deployment profile cases, called by the isolated bootstrap suite."""
import hashlib
import json
import os
import stat
import subprocess
import time


SAVE_PROMPTS = ("请输入固定站点 HTTPS 地址：", "请输入固定 API 密钥（输入可见）：")
PROFILE_FIXTURE = r'''
profile_probe() {
    command python3 "$SRNODES_TEST_PROFILE_PROBE" "$BASHPID" || exit 88
}
mktemp() {
    local created
    profile_probe
    if [[ ${SRNODES_TEST_PROFILE_HOLD-} == create && $* == *'.srnodes-profile.'* ]]; then
        created=$(command mktemp "$@") || return $?
        builtin printf '%s\n' synthetic_profile_waiting >&3
        sleep 1
        builtin printf '%s\n' "$created"
    else command mktemp "$@"; fi
}
stat() {
    profile_probe
    if [[ ${SRNODES_TEST_PROFILE_HOLD-} == publish && ${!#} == *'.srnodes-profile.'*/profile ]]; then
        builtin printf '%s\n' synthetic_profile_waiting >&3
        sleep 1
    fi
    command stat "$@"
}
export -f profile_probe mktemp stat
'''


def profile_cases(h, output, command_prefix, base_env, key, result):
    site = b"https://bootstrap.example.test"
    secret = key.encode()
    content = b"WEBAPI_URL=" + site + b"\nWEBAPI_TOKEN=" + secret + b"\n"
    original_prompts = h.INPUT_PROMPTS
    h.INPUT_PROMPTS = (*h.INPUT_PROMPTS, *SAVE_PROMPTS)

    def run_case(name, *, save=False, mode="program", batch=False, data=content,
                 file_kind="regular", inputs=None, prompts=None, interrupt=None,
                 code=0, nodes=(), download=False, tty=True, hold="", extra=(),
                 expected_content=None, expected_key=secret, exits=None, initial_echo=True):
        folder = output / name
        folder.mkdir(mode=0o700)
        path = folder / "profile"
        if data is not None:
            path.write_bytes(data)
            path.chmod(0o600)
        if file_kind == "public":
            path.chmod(0o644)
        elif file_kind == "nonroot":
            os.chown(path, 65534, 65534)
        elif file_kind == "symlink":
            path.rename(folder / "target")
            path.symlink_to(folder / "target")
        elif file_kind == "hardlink":
            os.link(path, folder / "other")
        elif file_kind == "unsafe_parent":
            folder.chmod(0o777)
        archive = folder / h.ARCHIVE
        h.build_archive(archive, "valid")
        record, downloads = folder / "invocations.jsonl", folder / "downloads.txt"
        env = dict(base_env)
        env.update(SRNODES_TEST_ARCHIVE=str(archive), SRNODES_TEST_RESULT=str(record),
                   SRNODES_TEST_DOWNLOADS=str(downloads), SRNODES_TEST_FAILURE="valid",
                   SRNODES_TEST_SINGLE_EXIT="0", SRNODES_TEST_PROFILE_HOLD=hold,
                   SRNODES_TEST_BATCH_EXITS=json.dumps(exits or {}))
        probe = folder / "profile-probe.py"
        expected_file = folder / "expected-secret"
        expected_file.write_bytes(expected_key)
        expected_file.chmod(0o600)
        probe.write_text("""import os,pathlib,sys
key=pathlib.Path(os.environ['SRNODES_TEST_PROFILE_EXPECTED']).read_bytes()
values=[value.encode() for value in os.environ.values()]
values.extend(pathlib.Path('/proc',sys.argv[1],'cmdline').read_bytes().split(b'\\0'))
if key and any(key in value for value in values):
    pathlib.Path(os.environ['SRNODES_TEST_PROFILE_LEAK']).write_text('credential_exposure')
    sys.exit(88)
""")
        env.update(SRNODES_TEST_PROFILE_PROBE=str(probe), SRNODES_TEST_PROFILE_EXPECTED=str(expected_file),
                   SRNODES_TEST_PROFILE_LEAK=str(folder / "credential-leak"))
        env.update({name: "synthetic-inherited" for name in
                    ("input_site", "input_key", "line", "value", "profile_data", "reader_text", "reader_value")})
        command = list(command_prefix)
        command[4] = PROFILE_FIXTURE + command[4]
        command += (["--save-profile", str(path)] if save else
                    [mode, *(["--batch-add"] if batch else []), "--profile", str(path), *extra])
        before = path.read_bytes() if path.exists() else None
        def snapshot():
            if not path.exists() and not path.is_symlink():
                return None
            item = path.lstat()
            return (item.st_dev, item.st_ino, item.st_mode, item.st_uid, item.st_gid,
                    item.st_size, item.st_nlink, item.st_mtime_ns)
        before_identity = snapshot()
        if tty:
            done = h.interactive_run(command, env, inputs or [], prompts or [], interrupt,
                                    check_terminal=True, evidence=(folder, [secret, expected_key]),
                                    initial_echo=initial_echo)
        else:
            done = subprocess.run(command, input=b"", env=env, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, timeout=45, check=False)
        transcript = done.stdout + done.stderr
        h.save_redacted_transcript(folder, transcript, [secret, expected_key])
        h.require(done.returncode == code, name + "_exit_status")
        h.require(not (folder / "credential-leak").exists(), name + "_no_credential_in_child_env_or_args")
        h.require((downloads.read_text().splitlines() if downloads.exists() else []) ==
                  (["manager_raw", h.ARCHIVE, h.ARCHIVE + ".sha256"] if download else []),
                  name + "_download_boundary")
        if save:
            h.check_credential_output(transcript, expected_key, len(prompts or []) == 2,
                                      [secret, expected_key])
            h.require(not record.exists(), name + "_never_installs")
            expected = expected_content if code == 0 else before
            h.require((path.read_bytes() if path.exists() else None) == expected, name + "_atomic_content")
            if code == 0:
                item = path.stat()
                h.require(stat.S_IMODE(item.st_mode) == 0o600 and item.st_uid == 0 and item.st_nlink == 1,
                          name + "_private_file")
            h.require(not list(folder.glob(".srnodes-profile.*")), name + "_temp_cleanup")
            if hold:
                # The injected helper delay is one second. Check again after it
                # would have finished even if it had outlived the parent.
                time.sleep(1.1)
                h.require(not list(folder.glob(".srnodes-profile.*")) and
                          (path.read_bytes() if path.exists() else None) == before,
                          name + "_no_late_publication")
        else:
            records = ([json.loads(line) for line in record.read_text().splitlines()] if batch else
                       [json.loads(record.read_text())]) if record.exists() else []
            h.require(len(records) == len(nodes), name + "_installer_count")
            for item, node in zip(records, nodes):
                expected = {"args": [mode, *(["--create-only"] if batch else [])],
                            "stdin_sha256": hashlib.sha256(site + b"\n" + expected_key + b"\n" + node.encode() + b"\n").hexdigest(),
                            "credential_in_environment": False, "credential_in_arguments": False}
                if batch:
                    expected["node"] = node
                h.require(item == expected, name + "_exact_private_input")
            h.require(secret not in transcript and expected_key not in transcript, name + "_no_credential_output")
            h.require(not (folder / "executed").exists(), name + "_no_shell_evaluation")
        if not save or code != 0:
            h.require(snapshot() == before_identity and
                      (path.read_bytes() if path.exists() else None) == before,
                      name + "_original_file_unchanged")
        folder.chmod(0o700)
        result["checks"].append({"name": name, "status": "passed", "exit_code": done.returncode})

    try:
        for initial_echo in (True, False):
            run_case("profile_save_new_echo_" + str(int(initial_echo)), save=True, data=None,
                     inputs=[site, secret], prompts=SAVE_PROMPTS, expected_content=content,
                     initial_echo=initial_echo)
        run_case("profile_save_replace", save=True, inputs=[site, secret + b"-updated"],
                 prompts=SAVE_PROMPTS, expected_content=content.replace(secret, secret + b"-updated"),
                 expected_key=secret + b"-updated")
        for name, entered, value in (
                ("backspace", secret + b"x\x7f", secret),
                ("ctrl_u", b"wrong\x15" + secret, secret),
                ("arrow_home", b"x" + secret + b"\x01\x1b[3~\x05", secret),
                ("utf8", "  密钥=值  ".encode(), "  密钥=值  ".encode()),
                ("long", b"a" * 4096, b"a" * 4096)):
            run_case("profile_save_" + name, save=True, data=None, inputs=[site, entered],
                     prompts=SAVE_PROMPTS, expected_content=content.replace(secret, value), expected_key=value)
        run_case("profile_save_unrelated_file", save=True, data=b"private unrelated file\n", code=1)
        for step in (0, 1):
            for kind in ("ctrl_c", "parent_term", "eof"):
                run_case("profile_save_cancel_" + str(step) + "_" + kind, save=True,
                         inputs=[site, secret][:step], prompts=SAVE_PROMPTS[:step],
                         interrupt=(SAVE_PROMPTS[step], kind), code={"ctrl_c": 130, "parent_term": 143, "eof": 1}[kind])
                run_case("profile_save_echo_off_cancel_" + str(step) + "_" + kind, save=True,
                         inputs=[site, secret][:step], prompts=SAVE_PROMPTS[:step], initial_echo=False,
                         interrupt=(SAVE_PROMPTS[step], kind), code={"ctrl_c": 130, "parent_term": 143, "eof": 1}[kind])
        for hold in ("create", "publish"):
            for existing in (False, True):
                run_case("profile_save_parent_term_" + hold + "_" + str(int(existing)),
                         save=True, data=content if existing else None, inputs=[site, secret + b"-new"],
                         prompts=SAVE_PROMPTS, interrupt=("synthetic_profile_waiting", "parent_term"),
                         code=143, hold=hold, expected_key=secret + b"-new")
        for mode in ("program", "docker"):
            run_case("profile_single_" + mode, mode=mode, inputs=[b"17"], prompts=["请输入节点 ID："],
                     nodes=["17"], download=True)
            run_case("profile_batch_" + mode, mode=mode, batch=True, inputs=[b"17,18 17,19", b""],
                     prompts=["请输入节点 ID 列表", "是否开始添加节点？[Y/n]（回车执行）："],
                     nodes=["17", "18", "19"], download=True)
        run_case("profile_batch_partial_failure", batch=True, inputs=[b"17,18,19", b"y"],
                 prompts=["请输入节点 ID 列表", "是否开始添加节点？[Y/n]（回车执行）："],
                 nodes=["17", "18", "19"], download=True, exits={"18": 1}, code=1)
        run_case("profile_batch_skip_existing", batch=True, inputs=[b"17,18", b""],
                 prompts=["请输入节点 ID 列表", "是否开始添加节点？[Y/n]（回车执行）："],
                 nodes=["17", "18"], download=True, exits={"17": 20})
        run_case("profile_batch_cancel", batch=True, inputs=[b"17,18", b"n"],
                 prompts=["请输入节点 ID 列表", "是否开始添加节点？[Y/n]（回车执行）："])
        run_case("profile_single_parent_term", interrupt=("请输入节点 ID：", "parent_term"), code=143, download=True)
        run_case("profile_batch_parent_term", batch=True, interrupt=("请输入节点 ID 列表", "parent_term"), code=143)
        run_case("profile_no_terminal", tty=False, code=1)
        run_case("profile_update_conflict", extra=["--node-id", "17"], code=1)
        run_case("profile_missing", data=None, code=1)
        for kind in ("public", "nonroot", "symlink", "hardlink", "unsafe_parent"):
            run_case("profile_reject_" + kind, file_kind=kind, code=1)
            run_case("profile_save_reject_" + kind, save=True, file_kind=kind, code=1)
        invalid = {
            "empty": b"", "missing_key": b"WEBAPI_URL=" + site + b"\n",
            "missing_url": b"WEBAPI_TOKEN=" + secret + b"\n",
            "duplicate": content + b"WEBAPI_TOKEN=" + secret + b"\n",
            "unknown_field": content + b"OTHER=value\n", "lowercase_field": content.replace(b"WEBAPI_URL", b"webapi_url"),
            "empty_value": content.replace(secret, b""), "not_https": content.replace(b"https://", b"http://"),
            "nul": content.replace(secret, secret + b"\x00tail"), "cr": content.replace(secret, secret + b"\r"),
            "tab": content.replace(secret, secret + b"\t"), "esc": content.replace(secret, secret + b"\x1b"),
            "del": content.replace(secret, secret + b"\x7f"), "long_value": content.replace(secret, b"a" * 4097),
            "large_file": b"x" * 16385, "extra_empty_line": content + b"\n",
        }
        for name, data in invalid.items():
            run_case("profile_invalid_" + name, data=data, code=1)
        marker = str(output / "profile_shell_literal" / "executed").encode()
        for name, value in (("exact_limit", b"a" * 4096), ("utf8_equals_spaces", "  密钥=值  ".encode()),
                            ("shell_literal", b"$(touch " + marker + b")`touch " + marker + b"`")):
            # Shell metacharacters remain raw data; the private parser never sources a profile.
            run_case("profile_" + name, data=content.replace(secret, value), expected_key=value,
                     inputs=[b"17"], prompts=["请输入节点 ID："], nodes=["17"], download=True)
    finally:
        h.INPUT_PROMPTS = original_prompts
