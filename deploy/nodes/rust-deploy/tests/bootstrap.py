#!/usr/bin/env python3
"""Exercise the real download script with a local curl fixture, on isolated Linux only."""
import argparse
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import secrets
import shutil
import stat
import subprocess
import sys
import tarfile


CACHE = Path("/root/srnodes-releases")
ARCHIVE = "jz-node-linux-amd64.tar.gz"
FILES = ("jz-node", "ca-certificates.crt", "SHA256SUMS", "install.sh",
         "configured-install.sh", "Dockerfile", ".dockerignore", "README.md", "BUILD.md")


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
curl() {
    local argument limit destination url file
    local -a expected=(--disable --fail --silent --show-error --location
        --proto '=https' --proto-redir '=https' --disallow-username-in-url
        --max-redirs 5 --connect-timeout 15 --max-time 180 --max-filesize)
    for argument in "${expected[@]}"; do
        [[ $# -gt 0 && $1 == "$argument" ]] || return 81
        shift
    done
    [[ $# == 5 && $2 == --output && $4 == --url ]] || return 82
    limit=$1
    destination=$3
    url=$5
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
export -f curl gh
exec /bin/bash "$@"
'''

INSTALLER = b'''#!/bin/bash
set +x
set -eu
exec python3 "$SRNODES_TEST_RECORDER" "$@"
'''

RECORDER = '''import hashlib,json,os,pathlib,sys
data=sys.stdin.buffer.read()
lines=data.splitlines()
key=lines[1] if len(lines)>1 else b''
record={'args':sys.argv[1:],'stdin_sha256':hashlib.sha256(data).hexdigest(),
        'credential_in_environment':bool(key) and any(key in value.encode() for value in os.environ.values())}
pathlib.Path(os.environ['SRNODES_TEST_RESULT']).write_text(json.dumps(record))
print('synthetic_installer_reached',file=sys.stderr)
'''


def build_archive(path, variant):
    with tarfile.open(path, "w:gz", format=tarfile.USTAR_FORMAT) as archive:
        folder = tarfile.TarInfo("jznode-rust-bundle/")
        folder.type, folder.mode = tarfile.DIRTYPE, 0o700
        archive.addfile(folder)
        for name in FILES:
            body = INSTALLER if name == "install.sh" else b"synthetic bootstrap fixture\n"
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


def main():
    os.umask(0o077)
    output = None
    cache_identity = None
    result = {"status": "failed", "checks": [], "mock_download": True,
              "real_github_download_tested": False, "tty_tested": False}
    try:
        parser = Parser(allow_abbrev=False, add_help=False)
        for name in ("script", "fixture", "output"):
            parser.add_argument("--" + name, type=Path, required=True)
        args = parser.parse_args()
        require(sys.platform == "linux" and os.geteuid() == 0 and os.uname().machine == "x86_64",
                "isolated_linux_amd64_root_required")
        safe(args.script)
        safe(args.fixture)
        spec = importlib.util.spec_from_file_location("srnodes_bootstrap_fixture", args.fixture)
        require(spec is not None and spec.loader is not None, "fixture_module")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        module.Fixture.isolation(Probe())
        require(not CACHE.exists() and not CACHE.is_symlink(), "release_cache_must_not_exist")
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
                       SRNODES_TEST_VERSION="v0.1.0" if name == "explicit_release_version" else "v0.1.1",
                       GH_HOST="wrong-host.example.test")
            if name == "inherited_github_tokens":
                env.update(GH_TOKEN="synthetic-unused-gh-token", GITHUB_TOKEN="synthetic-unused-github-token")
            completed = subprocess.run(["/bin/bash", "--noprofile", "--norc", "-c", CURL_FIXTURE,
                                        "bootstrap-fixture", str(args.script), *arguments],
                                       input=stdin, env=env, stdout=subprocess.PIPE,
                                       stderr=subprocess.PIPE, timeout=45, check=False)
            if cache_identity is None and CACHE.exists():
                cache_identity = identity(CACHE)
            require((completed.returncode == 0) == success, name + "_exit_status")
            require(record.exists() == success, name + "_installer_reachability")
            require(key.encode() not in completed.stdout + completed.stderr, name + "_credential_output")
            require(not gh_call.exists(), name + "_github_cli_not_used")
            expected_downloads = [ARCHIVE, ARCHIVE + ".sha256"]
            if name in ("invalid_mode", "empty_mode", "node_id_settings_conflict",
                        "duplicate_option", "version_path_rejected"):
                expected_downloads = []
            elif variant == "download":
                expected_downloads = [ARCHIVE]
            require((downloads.read_text().splitlines() if downloads.exists() else []) == expected_downloads,
                    name + "_anonymous_download_contract")
            if success:
                item = json.loads(record.read_text())
                installer_arguments = ["program"] if name in ("default_program", "explicit_release_version") else arguments
                require(item == {"args": installer_arguments, "stdin_sha256": hashlib.sha256(stdin).hexdigest(),
                                 "credential_in_environment": False}, name + "_arguments_or_stdin")
                require(b"synthetic_installer_reached" in completed.stderr, name + "_installer_stderr")
            result["checks"].append({"name": name, "status": "passed", "exit_code": completed.returncode})
        require(hashlib.sha256(args.script.read_bytes()).hexdigest() == source_digest, "source_changed")
        require(not (CACHE / "bootstrap-traversal-marker").exists(), "archive_traversal")
        result["status"] = "passed"
    except BaseException as error:
        result["failure_type"] = type(error).__name__
        if isinstance(error, Failure):
            result["failure_code"] = str(error)
    finally:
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
