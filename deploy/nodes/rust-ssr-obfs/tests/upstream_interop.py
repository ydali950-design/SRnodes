#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Isolated, synthetic-only interoperability with the pinned Python client.

No configuration modules are read and no sockets are created. Only the six
manifest-verified source files are imported, directly from their verified bytes.
The final product remains Rust; this script is an external reference test.
"""

from __future__ import annotations

import argparse
import collections
import collections.abc
import contextlib
import hashlib
import importlib
import importlib.abc
import importlib.util
import io
import json
import logging
import os
from pathlib import Path
import selectors
import signal
import subprocess
import sys
import time
import types


IMAGE_DIGEST = "sha256:82ad4d5c3aa3499ab137f6a7c95d2842a9ab6e9467ef2dee6620c1f9eaddd531"
MODULE_FILES = {
    "shadowsocks": "shadowsocks/__init__.py",
    "shadowsocks.obfsplugin": "shadowsocks/obfsplugin/__init__.py",
    "shadowsocks.obfsplugin.obfs_tls": "shadowsocks/obfsplugin/obfs_tls.py",
    "shadowsocks.obfsplugin.plain": "shadowsocks/obfsplugin/plain.py",
    "shadowsocks.common": "shadowsocks/common.py",
    "shadowsocks.lru_cache": "shadowsocks/lru_cache.py",
}
FORBIDDEN_MODULES = {"configloader", "apiconfig", "userapiconfig", "importloader"}
KEY = bytes([0x42]) * 32
MAX_INPUT = 256 * 1024
MAX_REPLY = 1024 * 1024
RUN_SECONDS = 55.0
COMMAND_SECONDS = 5.0
CURRENT_CASE = "initialization"


class FixtureFailure(Exception):
    """Fixed internal category only; exception contents are never printed."""


def require(condition, category):
    if not condition:
        raise FixtureFailure(category)


def verify_sources(source_root):
    manifest_path = Path(__file__).with_name("upstream-manifest.json")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    require(manifest.get("imageDigest") == IMAGE_DIGEST, "manifest_image")
    files = manifest.get("files")
    require(isinstance(files, dict), "manifest_files")
    require(set(files) == set(MODULE_FILES.values()), "manifest_file_set")
    root = source_root.resolve(strict=True)
    require(root.is_dir(), "source_directory")
    verified = {}
    for module_name, relative in MODULE_FILES.items():
        source = root.joinpath(relative).resolve(strict=True)
        require(root in source.parents, "source_outside_root")
        require(source == root.joinpath(relative), "source_alias_forbidden")
        require(source.is_file() and source.stat().st_size <= 2 * 1024 * 1024,
                "source_size")
        contents = source.read_bytes()
        require(hashlib.sha256(contents).hexdigest() == files[relative], "source_hash")
        verified[module_name] = contents
    return verified


class VerifiedLoader(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    def __init__(self, sources):
        self.sources = sources

    def find_spec(self, fullname, path=None, target=None):
        if fullname in FORBIDDEN_MODULES:
            raise FixtureFailure("configuration_import_forbidden")
        if fullname == "shadowsocks" or fullname.startswith("shadowsocks."):
            require(fullname in self.sources, "unverified_upstream_import")
            package = MODULE_FILES[fullname].endswith("/__init__.py")
            return importlib.util.spec_from_loader(fullname, self, is_package=package)
        return None

    def create_module(self, spec):
        return None

    def exec_module(self, module):
        name = module.__spec__.name
        source = self.sources[name]
        # Execute exactly the verified bytes; do not reopen a mutable source path.
        code = compile(source, "<verified-upstream:" + MODULE_FILES[name] + ">", "exec")
        exec(code, module.__dict__)


def forbidden_config(*args, **kwargs):
    raise FixtureFailure("fixture_config_forbidden")


def block_network(event, args):
    # Importing the standard socket module is allowed; creating/using sockets is not.
    if event.startswith("socket."):
        raise FixtureFailure("fixture_network_forbidden")


def load_client(sources):
    require(not any(name == "shadowsocks" or name.startswith("shadowsocks.")
                    or name in FORBIDDEN_MODULES for name in sys.modules),
            "upstream_already_imported")
    sys.dont_write_bytecode = True
    sys.addaudithook(block_network)
    fixture_config = types.ModuleType("configloader")
    fixture_config.load_config = forbidden_config
    fixture_config.get_config = forbidden_config
    sys.modules["configloader"] = fixture_config
    # Exact compatibility shim required by lru_cache.py:51 on modern Python.
    collections.MutableMapping = collections.abc.MutableMapping
    sys.meta_path.insert(0, VerifiedLoader(sources))
    logging.disable(logging.CRITICAL)
    # The upstream lru_cache import prints a fixed OrderedDict notice.
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        module = importlib.import_module("shadowsocks.obfsplugin.obfs_tls")
    require(not any(name in sys.modules for name in FORBIDDEN_MODULES - {"configloader"}),
            "unexpected_configuration_module")
    return module.tls_ticket_auth


class Peer:
    def __init__(self, binary, deadline):
        executable = binary.resolve(strict=True)
        require(executable.is_file() and os.access(executable, os.X_OK), "rust_executable")
        self.deadline = deadline
        self.pending = bytearray()
        self.process = subprocess.Popen(
            [str(executable)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, start_new_session=True, bufsize=0,
        )
        try:
            os.set_blocking(self.process.stdin.fileno(), False)
            os.set_blocking(self.process.stdout.fileno(), False)
        except BaseException:
            self.close()
            raise

    def wait_ready(self, stream, events, command_deadline):
        remaining = min(self.deadline, command_deadline) - time.monotonic()
        require(remaining > 0, "command_timeout")
        with selectors.DefaultSelector() as selector:
            selector.register(stream, events)
            require(bool(selector.select(remaining)), "command_timeout")

    def write(self, data, command_deadline):
        offset = 0
        while offset < len(data):
            self.wait_ready(self.process.stdin, selectors.EVENT_WRITE, command_deadline)
            try:
                size = os.write(self.process.stdin.fileno(), data[offset:])
            except BlockingIOError:
                continue
            require(size > 0, "rust_input_closed")
            offset += size

    def readline(self, command_deadline):
        while True:
            end = self.pending.find(b"\n")
            if end >= 0:
                line = bytes(self.pending[:end])
                del self.pending[:end + 1]
                return line
            require(len(self.pending) <= MAX_REPLY, "rust_output_limit")
            self.wait_ready(self.process.stdout, selectors.EVENT_READ, command_deadline)
            try:
                data = os.read(self.process.stdout.fileno(), 65536)
            except BlockingIOError:
                continue
            require(bool(data), "rust_output_closed")
            self.pending.extend(data)

    def command(self, operation, payload=None):
        require(operation in ("NEW", "QUIT", "FEED", "ENCODE"), "driver_operation")
        if payload is None:
            require(operation in ("NEW", "QUIT"), "driver_missing_payload")
            command = operation.encode("ascii") + b"\n"
        else:
            require(operation in ("FEED", "ENCODE") and len(payload) <= MAX_INPUT,
                    "driver_payload_limit")
            command = operation.encode("ascii") + b" " + payload.hex().encode("ascii") + b"\n"
        command_deadline = min(self.deadline, time.monotonic() + COMMAND_SECONDS)
        self.write(command, command_deadline)
        fields = {}
        total = 0
        while True:
            line = self.readline(command_deadline)
            total += len(line)
            require(total <= MAX_REPLY, "rust_response_limit")
            if line == b"OK":
                break
            require(not line.startswith(b"ERR "), "rust_rejected")
            label, separator, value = line.partition(b" ")
            require(separator == b" " and label in (b"SEND", b"DATA", b"HOST")
                    and label not in fields, "rust_response_shape")
            require(len(value) % 2 == 0 and all(byte in b"0123456789abcdef" for byte in value),
                    "rust_response_hex")
            fields[label] = bytes.fromhex(value.decode("ascii"))
        expected = {b"SEND", b"DATA"} if operation == "FEED" else (
            {b"SEND"} if operation == "ENCODE" else set())
        require(set(fields) - {b"HOST"} == expected
                and (b"HOST" not in fields or operation == "FEED"), "rust_response_fields")
        return fields

    def close(self):
        # Popen starts a private session; kill only this owned subprocess group.
        try:
            os.killpg(self.process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        try:
            self.process.wait(timeout=2)
        finally:
            self.process.stdin.close()
            self.process.stdout.close()


def payload_of_size(size):
    pattern = bytes(range(251))
    return (pattern * (size // len(pattern) + 1))[:size]


def chunks(data, mode):
    if isinstance(mode, int):
        yield data[:mode]
        yield data[mode:]
    elif mode == "bytewise":
        for byte in data:
            yield bytes([byte])
    elif mode == "mixed":
        sizes = (1, 2, 3, 4, 5, 11, 1024, 65536, MAX_INPUT)
        offset = 0
        turn = 0
        while offset < len(data):
            length = sizes[turn % len(sizes)]
            yield data[offset:offset + length]
            offset += length
            turn += 1
    elif mode == "whole":
        for offset in range(0, len(data), MAX_INPUT):
            yield data[offset:offset + MAX_INPUT]
        if not data:
            yield b""
    else:
        raise FixtureFailure("fragment_mode")


def feed(peer, wire, mode):
    sendback = []
    ciphertext = []
    hosts = []
    for part in chunks(wire, mode):
        # An explicit split can leave a large suffix; keep the native input bound.
        for bounded in chunks(part, "whole"):
            out = peer.command("FEED", bounded)
            if out[b"SEND"]:
                sendback.append(out[b"SEND"])
            ciphertext.append(out[b"DATA"])
            if b"HOST" in out:
                hosts.append(out[b"HOST"])
    return sendback, b"".join(ciphertext), hosts


def make_client(factory, host, obfs_param):
    client = factory("tls1.2_ticket_auth")
    client.set_server_info(types.SimpleNamespace(
        key=KEY, data=client.init_data(), obfs_param=obfs_param, host=host,
    ))
    return client


def exchange(peer, factory, size=17, host="MiXeD.fixture.invalid", obfs_param="",
             allowed_hosts=(b"MiXeD.fixture.invalid",), hello_mode="whole",
             finished_mode="whole", multiple_frames=False):
    peer.command("NEW")
    client = make_client(factory, host, obfs_param)
    payload = payload_of_size(size)
    # The old pre-handshake buffer uses one u16 record; test larger data after Finished.
    initial = payload if size <= 65535 else b""
    hello = client.client_encode(initial)
    sendback, decoded, hosts = feed(peer, hello, hello_mode)
    require(len(sendback) == 1 and decoded == b"", "hello_output")
    if allowed_hosts:
        require(len(hosts) == 1 and hosts[0] in allowed_hosts, "hello_host")
    else:
        require(hosts == [], "unexpected_host")
    clear, reply = client.client_decode(sendback[0])
    require(clear == b"" and reply is True, "upstream_server_flight")

    finish = client.client_encode(b"")
    sendback, decoded, hosts = feed(peer, finish, finished_mode)
    require(sendback == [] and decoded == initial and hosts == [], "finished_output")
    if not initial and payload:
        sendback, decoded, hosts = feed(peer, client.client_encode(payload), "mixed")
        require(sendback == [] and decoded == payload and hosts == [], "large_upload")

    if multiple_frames:
        pieces = [payload_of_size(length) for length in (1, 2048, 2049, 65535, MAX_INPUT)]
        wire = b"".join(client.client_encode(piece) for piece in pieces)
        sendback, decoded, hosts = feed(peer, wire, "mixed")
        require(sendback == [] and decoded == b"".join(pieces) and hosts == [],
                "coalesced_application_records")

    expected_reply = payload[::-1]
    wire = peer.command("ENCODE", expected_reply)[b"SEND"]
    decoded = []
    # Handshake bytes are authenticated as a whole above. Application records
    # use the upstream receive buffer and can be fragmented normally.
    for part in chunks(wire, "mixed" if wire else "whole"):
        clear, reply = client.client_decode(part)
        require(reply is False, "unexpected_handshake_reply")
        decoded.append(clear)
    require(b"".join(decoded) == expected_reply, "downstream_round_trip")
    return len(hello), len(finish)


def mark_case(name):
    global CURRENT_CASE
    CURRENT_CASE = name


def passed(name):
    print("PASS " + name, flush=True)


def run_cases(peer, factory):
    hosts = (
        ("MiXeD.fixture.invalid", "", (b"MiXeD.fixture.invalid",)),
        ("unused.fixture.invalid", "PaRaM.fixture.invalid", (b"PaRaM.fixture.invalid",)),
        ("unused.fixture.invalid", "One.fixture.invalid,Two.fixture.invalid",
         (b"One.fixture.invalid", b"Two.fixture.invalid")),
        ("192.0.2.1", "", ()),
        ("", "", ()),
        ("unused.fixture.invalid", "ending5", ()),
    )
    for host_number, (host, parameter, names) in enumerate(hosts):
        for size in (0, 1, 2047, 2048, 2049, 65535, MAX_INPUT):
            name = "host_{}_payload_{}".format(host_number, size)
            mark_case(name)
            exchange(peer, factory, size, host, parameter, names)
            passed(name)

    mark_case("fragment_probe")
    hello_length, _ = exchange(peer, factory, size=0)
    for split in range(hello_length + 1):
        mark_case("hello_split_{}".format(split))
        exchange(peer, factory, hello_mode=split)
    passed("hello_all_split_points")

    mark_case("hello_bytewise")
    exchange(peer, factory, hello_mode="bytewise")
    passed(CURRENT_CASE)

    # No queued application data: this is exactly the old CCS/Finished flight.
    mark_case("finished_probe")
    _, finished_length = exchange(peer, factory, size=0)
    require(finished_length == 43, "reference_finished_size")
    for split in range(finished_length + 1):
        mark_case("finished_split_{}".format(split))
        exchange(peer, factory, size=0, finished_mode=split)
    passed("finished_all_split_points")

    mark_case("finished_bytewise_with_queued_data")
    exchange(peer, factory, finished_mode="bytewise")
    passed(CURRENT_CASE)

    mark_case("coalesced_application_records")
    exchange(peer, factory, size=MAX_INPUT, multiple_frames=True)
    passed(CURRENT_CASE)


def alarm_expired(signum, frame):
    raise FixtureFailure("total_timeout")


class Arguments(argparse.ArgumentParser):
    def error(self, message):
        raise FixtureFailure("arguments_invalid")


def main():
    peer = None
    alarm_installed = False
    success = False
    old_handler = None
    try:
        parser = Arguments(description=__doc__)
        parser.add_argument("--source-root", type=Path, required=True)
        parser.add_argument("--rust-binary", type=Path, required=True)
        args = parser.parse_args()
        require(os.name == "posix" and hasattr(signal, "setitimer"), "posix_required")
        deadline = time.monotonic() + RUN_SECONDS
        old_handler = signal.signal(signal.SIGALRM, alarm_expired)
        signal.setitimer(signal.ITIMER_REAL, RUN_SECONDS)
        alarm_installed = True

        mark_case("source_manifest")
        sources = verify_sources(args.source_root)
        passed(CURRENT_CASE)
        mark_case("upstream_import_without_configuration")
        factory = load_client(sources)
        passed(CURRENT_CASE)
        mark_case("rust_fixture_start")
        peer = Peer(args.rust_binary, deadline)
        run_cases(peer, factory)
        mark_case("rust_fixture_shutdown")
        peer.command("QUIT")
        success = True
    except (Exception, KeyboardInterrupt):
        # Never print exception strings, source paths, input, key or wire bytes.
        print("FAIL " + CURRENT_CASE, flush=True)
    finally:
        if alarm_installed:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, old_handler)
        if peer is not None:
            try:
                peer.close()
            except Exception:
                print("FAIL rust_fixture_cleanup", flush=True)
                success = False
    if success:
        passed("upstream_interop_all")
    return 0 if success else 1


if __name__ == "__main__":
    sys.exit(main())
