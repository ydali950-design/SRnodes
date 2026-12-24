#!/usr/bin/env python3
"""Exercise the real download script with a local gh fixture, on isolated Linux only."""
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


GH_FIXTURE = r'''
gh() {
    [[ ${GH_HOST-} == github.com ]] || return 81
    if [[ $# == 4 && $1 == auth && $2 == status && $3 == --hostname && $4 == github.com ]]; then return 0; fi
    [[ ${SRNODES_TEST_FAILURE-} != download ]] || return 82
    [[ $# == 11 && $1 == release && $2 == download && $3 == v0.1.1 &&
       $4 == --repo && $5 == ydali950-design/SRnodes &&
       $6 == --pattern && $7 == jz-node-linux-amd64.tar.gz &&
       $8 == --pattern && $9 == jz-node-linux-amd64.tar.gz.sha256 && ${10} == --dir ]] || return 83
    cp -- "$SRNODES_TEST_ARCHIVE" "${11}/jz-node-linux-amd64.tar.gz" || return
    cp -- "$SRNODES_TEST_ARCHIVE.sha256" "${11}/jz-node-linux-amd64.tar.gz.sha256"
}
export -f gh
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
              "real_github_authentication_tested": False, "tty_tested": False}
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
            ("initial_options", "valid", ["program", "--bind-ipv4", "127.0.0.2",
                "--bind-ipv6", "off", "--proxy-protocol", "required"], data, True),
            ("upgrade_without_credentials", "valid", ["docker", "--node-id", "17"], b"", True),
            ("node_id_settings_conflict", "valid", ["program", "--node-id", "17",
                "--proxy-protocol", "required"], data, False),
            ("duplicate_option", "valid", ["program", "--bind-ipv4", "127.0.0.2",
                "--bind-ipv4", "127.0.0.3"], data, False),
        ]
        cases += [(kind, kind, ["program"], data, False)
                  for kind in ("download", "checksum", "extra", "traversal", "duplicate", "symlink", "hardlink")]
        source_digest = hashlib.sha256(args.script.read_bytes()).hexdigest()
        for name, variant, arguments, stdin, success in cases:
            folder = output / name
            folder.mkdir(mode=0o700)
            archive = folder / ARCHIVE
            build_archive(archive, variant)
            record = folder / "invocation.json"
            env = dict(os.environ)
            env.update(SRNODES_TEST_ARCHIVE=str(archive), SRNODES_TEST_RECORDER=str(recorder),
                       SRNODES_TEST_RESULT=str(record), SRNODES_TEST_FAILURE=variant,
                       GH_HOST="wrong-host.example.test")
            completed = subprocess.run(["/bin/bash", "--noprofile", "--norc", "-c", GH_FIXTURE,
                                        "bootstrap-fixture", str(args.script), *arguments],
                                       input=stdin, env=env, stdout=subprocess.PIPE,
                                       stderr=subprocess.PIPE, timeout=45, check=False)
            if cache_identity is None and CACHE.exists():
                cache_identity = identity(CACHE)
            require((completed.returncode == 0) == success, name + "_exit_status")
            require(record.exists() == success, name + "_installer_reachability")
            require(key.encode() not in completed.stdout + completed.stderr, name + "_credential_output")
            if success:
                item = json.loads(record.read_text())
                require(item == {"args": arguments, "stdin_sha256": hashlib.sha256(stdin).hexdigest(),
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
