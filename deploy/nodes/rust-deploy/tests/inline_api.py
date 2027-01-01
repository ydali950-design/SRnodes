"""Explicit API arguments: real PTY, existing private installer stdin."""
import hashlib
import json
import subprocess


def inline_api_cases(h, output, command_prefix, base_env, key, result):
    site = "https://bootstrap.example.test"
    secret = key
    node_prompt = "请输入节点 ID："
    list_prompt = "请输入节点 ID 列表"
    confirm_prompt = "是否开始添加节点？[Y/n]（回车执行）："

    def run(name, *, mode="program", batch=False, value=secret, url=site, arguments=None,
            extra=(), inputs=None, prompts=None, interrupt=None, code=0, nodes=(),
            download=False, tty=True, exits=None):
        folder = output / name
        folder.mkdir(mode=0o700)
        archive = folder / h.ARCHIVE
        h.build_archive(archive, "valid")
        record, downloads = folder / "invocations.jsonl", folder / "downloads.txt"
        env = dict(base_env)
        env.update(SRNODES_TEST_ARCHIVE=str(archive), SRNODES_TEST_RESULT=str(record),
                   SRNODES_TEST_DOWNLOADS=str(downloads), SRNODES_TEST_FAILURE="valid",
                   SRNODES_TEST_SINGLE_EXIT="0", SRNODES_TEST_BATCH_EXITS=json.dumps(exits or {}),
                   input_site="synthetic-inherited", input_key="synthetic-inherited")
        flags = ["--api-url", url, "--api-key", value] if arguments is None else arguments
        command = [*command_prefix, mode, *flags, *(["--batch-add"] if batch else []), *extra]
        if tty:
            done = h.interactive_run(command, env, inputs or [], prompts or [], interrupt,
                                    check_terminal=True, evidence=(folder, [value.encode(), secret.encode()]))
        else:
            done = subprocess.run(command, input=b"", env=env, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, timeout=45, check=False)
        transcript = done.stdout + done.stderr
        h.save_redacted_transcript(folder, transcript, [value.encode(), secret.encode()])
        h.require(done.returncode == code, name + "_exit_status")
        h.require(not value or value.encode() not in transcript, name + "_no_key_output")
        h.require(secret.encode() not in transcript, name + "_no_key_output")
        h.require(h.KEY_PROMPT.encode() not in transcript and "请输入站点 HTTPS 地址：".encode() not in transcript,
                  name + "_credentials_not_prompted_again")
        h.require((downloads.read_text().splitlines() if downloads.exists() else []) ==
                  (["manager_raw", h.ARCHIVE, h.ARCHIVE + ".sha256"] if download else []),
                  name + "_download_boundary")
        records = ([json.loads(line) for line in record.read_text().splitlines()] if batch else
                   [json.loads(record.read_text())]) if record.exists() else []
        h.require(len(records) == len(nodes), name + "_installer_count")
        for item, node in zip(records, nodes):
            expected = {"args": [mode, *(["--create-only"] if batch else [])],
                        "stdin_sha256": hashlib.sha256((url + "\n" + value + "\n" + node + "\n").encode()).hexdigest(),
                        "credential_in_environment": False, "credential_in_arguments": False}
            if batch:
                expected["node"] = node
            h.require(item == expected, name + "_exact_installer_stdin_without_credentials_in_child_args")
        h.require(not (folder / "executed").exists(), name + "_no_shell_evaluation")
        result["checks"].append({"name": name, "status": "passed", "exit_code": done.returncode})

    for mode in ("program", "docker"):
        run("inline_single_" + mode, mode=mode, inputs=[b"17"], prompts=[node_prompt], nodes=["17"], download=True)
        run("inline_batch_" + mode, mode=mode, batch=True, inputs=[b"17,18 17", b""],
            prompts=[list_prompt, confirm_prompt], nodes=["17", "18"], download=True)
    run("inline_reverse_order", arguments=["--api-key", secret, "--api-url", site],
        inputs=[b"17"], prompts=[node_prompt], nodes=["17"], download=True)
    for name, value in (("spaces_utf8_equals", "  密钥=值 " + secret + "  "), ("max_bytes", "a" * 4096)):
        run("inline_" + name, value=value, inputs=[b"17"], prompts=[node_prompt], nodes=["17"], download=True)
    marker = str(output / "inline_shell_literal" / "executed")
    run("inline_shell_literal", value="$(touch " + marker + ");`touch " + marker + "`",
        inputs=[b"17"], prompts=[node_prompt], nodes=["17"], download=True)
    run("inline_batch_partial_failure", batch=True, inputs=[b"17,18,19", b""],
        prompts=[list_prompt, confirm_prompt], nodes=["17", "18", "19"], download=True,
        exits={"18": 1}, code=1)
    run("inline_batch_skip_existing", batch=True, inputs=[b"17,18", b""],
        prompts=[list_prompt, confirm_prompt], nodes=["17", "18"], download=True, exits={"17": 20})
    run("inline_batch_decline", batch=True, inputs=[b"17,18", b"n"], prompts=[list_prompt, confirm_prompt])
    for kind in ("ctrl_c", "parent_term", "eof"):
        code = {"ctrl_c": 130, "parent_term": 143, "eof": 1}[kind]
        run("inline_single_" + kind, interrupt=(node_prompt, kind), code=code, download=True)
        run("inline_batch_" + kind, batch=True, interrupt=(list_prompt, kind), code=code)
    run("inline_batch_confirm_parent_term", batch=True, inputs=[b"17"], prompts=[list_prompt],
        interrupt=(confirm_prompt, "parent_term"), code=143)
    run("inline_nonterminal", tty=False, code=1)
    for name, flags in (
            ("only_url", ["--api-url", site]), ("only_key", ["--api-key", secret]),
            ("missing_url_value", ["--api-url"]), ("missing_key_value", ["--api-url", site, "--api-key"]),
            ("duplicate_url", ["--api-url", site, "--api-key", secret, "--api-url", site]),
            ("duplicate_key", ["--api-url", site, "--api-key", secret, "--api-key", secret])):
        run("inline_reject_" + name, arguments=flags, code=1)
    for name, extra in (("profile", ["--profile", "/root/srnodes-deploy-profile"]),
                        ("existing_node", ["--node-id", "17"]),
                        ("manager", ["--install-manager"]), ("update_all", ["--update-all"]),
                        ("save_profile", ["--save-profile", "/root/srnodes-deploy-profile"])):
        run("inline_conflict_" + name, extra=extra, code=1)
    for name, value in (("empty", ""), ("too_long", "a" * 4097), ("tab", secret + "\t"),
                        ("lf", secret + "\n"), ("cr", secret + "\r"), ("esc", secret + "\x1b")):
        run("inline_invalid_key_" + name, value=value, code=1)
    run("inline_invalid_url_empty", url="", code=1)
    run("inline_invalid_url_http", url=site.replace("https://", "http://"), code=1)
