#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Synthetic, offline auth_aes128_md5/sha1 interoperability against pinned sources.

The production module is Rust. This external test imports only hash-verified
Python sources; configuration access and socket creation are forbidden. CBC is
an explicitly disclosed adapter using the original EVP_BytesToKey function and
OpenSSL, because the pinned client Encryptor call and explicit-IV path are broken.
"""

from __future__ import annotations

import argparse
import ast
import collections
import collections.abc
import contextlib
import ctypes
import ctypes.util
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
import shutil
import signal
import struct
import subprocess
import sys
import time
import types


IMAGE_DIGEST = "sha256:82ad4d5c3aa3499ab137f6a7c95d2842a9ab6e9467ef2dee6620c1f9eaddd531"
MODULE_FILES = {
    "shadowsocks": "shadowsocks/__init__.py",
    "shadowsocks.obfsplugin": "shadowsocks/obfsplugin/__init__.py",
    "shadowsocks.obfsplugin.auth": "shadowsocks/obfsplugin/auth.py",
    "shadowsocks.obfsplugin.plain": "shadowsocks/obfsplugin/plain.py",
    "shadowsocks.common": "shadowsocks/common.py",
    "shadowsocks.lru_cache": "shadowsocks/lru_cache.py",
}
EXTRACT_FILES = {
    "shadowsocks/encrypt.py",
    "shadowsocks/crypto/sodium.py",
    "shadowsocks/tcprelay.py",
    "shadowsocks/obfsplugin/obfs_tls.py",
}
FORBIDDEN_MODULES = {"configloader", "apiconfig", "userapiconfig", "importloader"}
USER_PASSWORDS = {901: "fixture-user-password", 902: "fixture-second-user-password"}
METHOD = "aes-256-cfb"
PROTOCOL = "auth_aes128_md5"
IV = bytes([7]) * 16
REFERENCE_CIPHER = None
UNIX_TIME = 1_700_000_000
MAX_STDIN = 1024 * 1024
MAX_STDOUT = 2 * 1024 * 1024
RUN_SECONDS = 55.0
COMMAND_SECONDS = 5.0
CURRENT_CASE = "initialization"
DEADLINE = 0.0


class FixtureFailure(Exception):
    """Fixed category only; exception strings are never emitted."""


def require(condition, category):
    if not condition:
        raise FixtureFailure(category)


def verify_sources(source_root):
    manifest = json.loads(Path(__file__).with_name("upstream-manifest.json").read_text(encoding="utf-8"))
    require(manifest.get("imageDigest") == IMAGE_DIGEST, "manifest_image")
    files = manifest.get("files")
    require(isinstance(files, dict) and set(files) == set(MODULE_FILES.values()) | EXTRACT_FILES,
            "manifest_files")
    root = source_root.resolve(strict=True)
    require(root.is_dir(), "source_directory")
    verified = {}
    for relative in sorted(files):
        source = root.joinpath(relative).resolve(strict=True)
        require(root in source.parents and source == root.joinpath(relative), "source_alias")
        require(source.is_file() and source.stat().st_size <= 2 * 1024 * 1024, "source_size")
        contents = source.read_bytes()
        require(hashlib.sha256(contents).hexdigest() == files[relative], "source_hash")
        verified[relative] = contents
    return verified


class VerifiedLoader(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    def __init__(self, sources):
        self.sources = sources

    def find_spec(self, fullname, path=None, target=None):
        if fullname in FORBIDDEN_MODULES:
            raise FixtureFailure("configuration_import_forbidden")
        if fullname == "shadowsocks" or fullname.startswith("shadowsocks."):
            require(fullname in MODULE_FILES, "unverified_upstream_import")
            return importlib.util.spec_from_loader(
                fullname, self, is_package=MODULE_FILES[fullname].endswith("/__init__.py"))
        return None

    def create_module(self, spec):
        return None

    def exec_module(self, module):
        relative = MODULE_FILES[module.__spec__.name]
        # Execute the exact bytes already verified, never reopen the source path.
        exec(compile(self.sources[relative], "<verified:" + relative + ">", "exec"), module.__dict__)


def forbidden_config(*args, **kwargs):
    raise FixtureFailure("configuration_access_forbidden")


def block_network(event, args):
    if event.startswith("socket."):
        raise FixtureFailure("network_forbidden")


def run_process(argv, data, max_output):
    require(len(data) <= MAX_STDIN, "subprocess_input_limit")
    command_deadline = min(DEADLINE, time.monotonic() + COMMAND_SECONDS)
    process = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, start_new_session=True, bufsize=0)
    output = bytearray()
    reaped = False
    try:
        os.set_blocking(process.stdin.fileno(), False)
        os.set_blocking(process.stdout.fileno(), False)
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            offset = 0
            if data:
                selector.register(process.stdin, selectors.EVENT_WRITE)
            else:
                process.stdin.close()
            while selector.get_map():
                remaining = command_deadline - time.monotonic()
                require(remaining > 0, "subprocess_timeout")
                ready = selector.select(remaining)
                require(bool(ready), "subprocess_timeout")
                for key, event in ready:
                    if event & selectors.EVENT_WRITE:
                        try:
                            written = os.write(key.fd, data[offset:offset + 65536])
                        except BlockingIOError:
                            continue
                        require(written > 0, "subprocess_input_closed")
                        offset += written
                        if offset == len(data):
                            selector.unregister(process.stdin)
                            process.stdin.close()
                    else:
                        try:
                            block = os.read(key.fd, 65536)
                        except BlockingIOError:
                            continue
                        if not block:
                            selector.unregister(process.stdout)
                        else:
                            output.extend(block)
                            require(len(output) <= max_output, "subprocess_output_limit")
        return_code = process.wait(timeout=max(0.001, command_deadline - time.monotonic()))
        reaped = True
        require(return_code == 0, "subprocess_exit")
        return bytes(output)
    finally:
        try:
            # Once wait/poll has reaped the child, its PID can be reused. Never
            # signal that numeric process group after successful collection.
            # returncode also covers an interruption between wait and the flag.
            if not reaped and process.returncode is None:
                if process.poll() is None:
                    # Still owned and unreaped: PID reuse cannot occur yet.
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    process.wait(timeout=2)
                reaped = True
        finally:
            process.stdin.close()
            process.stdout.close()


def extract_evp(source):
    tree = ast.parse(source, filename="<verified:encrypt>")
    definitions = [node for node in tree.body
                   if isinstance(node, ast.FunctionDef) and node.name == "EVP_BytesToKey"]
    require(len(definitions) == 1, "evp_definition")
    scope = {"hashlib": hashlib, "cached_keys": {}}
    exec(compile(ast.Module(body=definitions, type_ignores=[]), "<verified:EVP_BytesToKey>", "exec"), scope)
    return scope["EVP_BytesToKey"]


def source_buffer_size(sources):
    # Only evaluate the exact constant expression already read in tcprelay.py.
    tree = ast.parse(sources["shadowsocks/tcprelay.py"])
    assignments = [node for node in tree.body if isinstance(node, ast.Assign)
                   and any(isinstance(target, ast.Name) and target.id == "BUF_SIZE" for target in node.targets)]
    require(len(assignments) == 1, "buffer_assignment")
    value = assignments[0].value
    require(isinstance(value, ast.BinOp) and isinstance(value.op, ast.Mult)
            and isinstance(value.left, ast.Constant) and value.left.value == 32
            and isinstance(value.right, ast.Constant) and value.right.value == 1024,
            "buffer_expression")
    def overhead(relative, class_name):
        tree = ast.parse(sources[relative])
        classes = [node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == class_name]
        require(len(classes) == 1, "overhead_class")
        initializers = [node for node in classes[0].body
                        if isinstance(node, ast.FunctionDef) and node.name == "__init__"]
        require(len(initializers) == 1, "overhead_initializer")
        assignments = [node for node in initializers[0].body if isinstance(node, ast.Assign)
                       and any(isinstance(target, ast.Attribute) and target.attr == "overhead"
                               and isinstance(target.value, ast.Name) and target.value.id == "self"
                               for target in node.targets)]
        require(len(assignments) == 1 and isinstance(assignments[0].value, ast.Constant)
                and type(assignments[0].value.value) is int, "overhead_literal")
        return assignments[0].value.value
    obfs_overhead = overhead("shadowsocks/obfsplugin/obfs_tls.py", "tls_ticket_auth")
    auth_overhead = overhead("shadowsocks/obfsplugin/auth.py", "auth_aes128_sha1")
    require((obfs_overhead, auth_overhead) == (5, 9), "overhead_values")
    return value.left.value * value.right.value - obfs_overhead - auth_overhead


def make_chacha_reference(source):
    # Execute only the exact hash-verified legacy stream adapter class. The
    # underlying primitive remains the system libsodium implementation.
    name = ctypes.util.find_library("sodium")
    require(name is not None, "libsodium_required")
    library = ctypes.CDLL(name)
    library.sodium_init.restype = ctypes.c_int
    require(library.sodium_init() >= 0, "libsodium_initialization")
    function = library.crypto_stream_chacha20_ietf_xor_ic
    function.restype = ctypes.c_int
    function.argtypes = (ctypes.c_void_p, ctypes.c_char_p, ctypes.c_ulonglong,
                         ctypes.c_char_p, ctypes.c_uint, ctypes.c_char_p)
    tree = ast.parse(source, filename="<verified:sodium>")
    definitions = [node for node in tree.body
                   if isinstance(node, ast.ClassDef) and node.name == "SodiumCrypto"]
    require(len(definitions) == 1, "sodium_definition")
    scope = {"loaded": True, "libsodium": library, "BLOCK_SIZE": 64,
             "buf_size": 2048, "buf": ctypes.create_string_buffer(2048),
             "create_string_buffer": ctypes.create_string_buffer,
             "c_char_p": ctypes.c_char_p, "byref": ctypes.byref}
    exec(compile(ast.Module(body=definitions, type_ignores=[]),
                 "<verified:SodiumCrypto>", "exec"), scope)
    adapter = scope["SodiumCrypto"]
    check = adapter("chacha20-ietf", bytes(32), bytes(12), 1)
    expected = bytes.fromhex(
        "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7"
        "da41597c5157488d7724e03fb8d84a376a43b8f41518a11cc387b669b2ee6586")
    require(check.encrypt(bytes(1)) + check.encrypt(bytes(63)) == expected,
            "sodium_standard_vector")
    return lambda key, nonce: adapter("chacha20-ietf", key, nonce, 1)


def make_cbc_adapter(evp, openssl_binary):
    class CbcAdapter:
        def __init__(self, password, method, crypto_path=None, iv=None):
            require(method == "aes-128-cbc" and isinstance(password, bytes), "cbc_method")
            require(crypto_path is None or crypto_path == bytes(16), "cbc_legacy_argument")
            require(iv is None or iv == bytes(16), "cbc_iv")
            self.key = evp(password, 16, 16)[0]

        def block(self, data, decrypt):
            require(len(data) == 16, "cbc_block_size")
            result = run_process(
                [str(openssl_binary), "enc", "-aes-128-cbc", "-d" if decrypt else "-e",
                 "-K", self.key.hex(), "-iv", bytes(16).hex(), "-nopad", "-nosalt"], data, 32)
            require(len(result) == 16, "cbc_output_size")
            return result

        def encrypt(self, data):
            return bytes(16) + self.block(data, False)

        def decrypt(self, data):
            # Old server passes zero IV + one block + a dummy trailing byte.
            require(len(data) == 33 and data[:16] == bytes(16) and data[-1:] == b"\0", "cbc_input")
            return self.block(data[16:32], True)

    return CbcAdapter


def load_reference(sources, openssl_binary):
    require(not any(name == "shadowsocks" or name.startswith("shadowsocks.")
                    or name in FORBIDDEN_MODULES for name in sys.modules), "upstream_preloaded")
    sys.dont_write_bytecode = True
    sys.addaudithook(block_network)
    fixture_config = types.ModuleType("configloader")
    fixture_config.load_config = forbidden_config
    fixture_config.get_config = forbidden_config
    sys.modules["configloader"] = fixture_config
    collections.MutableMapping = collections.abc.MutableMapping
    sys.meta_path.insert(0, VerifiedLoader(sources))
    evp = extract_evp(sources["shadowsocks/encrypt.py"])
    encrypt = types.ModuleType("shadowsocks.encrypt")
    encrypt.Encryptor = make_cbc_adapter(evp, openssl_binary)
    sys.modules["shadowsocks.encrypt"] = encrypt
    logging.disable(logging.CRITICAL)
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        package = importlib.import_module("shadowsocks")
        package.encrypt = encrypt
        auth = importlib.import_module("shadowsocks.obfsplugin.auth")
    fixed_time = types.SimpleNamespace(time=lambda: UNIX_TIME)
    auth.time = fixed_time
    sys.modules["shadowsocks.lru_cache"].time = fixed_time
    require(not any(name in sys.modules for name in FORBIDDEN_MODULES - {"configloader"}),
            "unexpected_config_module")
    return auth, evp(b"fixture-port-password", 32, len(IV))[0], source_buffer_size(sources)


def make_endpoint(auth, port_key, buffer_size, mode, uid, client):
    if PROTOCOL == "auth_aes128_md5":
        endpoint = auth.create_auth_aes128_md5(PROTOCOL)
    elif PROTOCOL == "auth_aes128_sha1":
        endpoint = auth.create_auth_aes128_sha1(PROTOCOL)
    else:
        raise FixtureFailure("protocol_invalid")
    parameter = "{}:{}".format(uid, USER_PASSWORDS[uid]) if client and uid is not None else "64"
    users = {} if mode == 0 else {uid: {"passwd": password} for uid, password in USER_PASSWORDS.items()}
    info = types.SimpleNamespace(data=endpoint.init_data(), protocol_param=parameter, users=users,
                                 is_multi_user=mode, recv_iv=IV, iv=IV, key=port_key,
                                 tcp_mss=1460, buffer_size=buffer_size,
                                 update_user_func=lambda identified: None,
                                 client="192.0.2.1", client_port=0)
    endpoint.set_server_info(info)
    return endpoint


def payload_of_size(size):
    pattern = bytes(range(251))
    return (pattern * (size // len(pattern) + 1))[:size]


def chunks(data, style):
    if isinstance(style, int):
        parts = (data[:style], data[style:])
    elif style == "bytewise":
        parts = (bytes([value]) for value in data)
    elif style == "mixed":
        def mixed():
            sizes = (1, 2, 3, 7, 11, 1024, 8191, 65536)
            offset = 0
            turn = 0
            while offset < len(data):
                size = sizes[turn % len(sizes)]
                yield data[offset:offset + size]
                offset += size
                turn += 1
        parts = mixed()
    elif style == "whole":
        parts = (data,)
    else:
        raise FixtureFailure("fragment_style")
    result = []
    for part in parts:
        result.extend(part[offset:offset + 65536] for offset in range(0, len(part), 65536))
        if not part:
            result.append(b"")
    return result


def rust_call(binary, request):
    raw = json.dumps(request, separators=(",", ":")).encode("ascii")
    result = json.loads(run_process([str(binary)], raw, MAX_STDOUT))
    require(isinstance(result, dict), "rust_shape")
    return result


def unhex(value):
    require(isinstance(value, str) and len(value) <= MAX_STDOUT and len(value) % 2 == 0
            and all(char in "0123456789abcdef" for char in value), "rust_hex")
    return bytes.fromhex(value)


def expected_principal(uid):
    return {"kind": "port_key"} if uid is None else {"kind": "user", "user_id": uid}


def tcp_exchange(binary, auth, port_key, buffer_size, mode, uid, size, style="whole"):
    upload = payload_of_size(size)
    client = make_endpoint(auth, port_key, buffer_size, mode, uid, True)
    wire = client.client_pre_encrypt(upload)
    reference = make_endpoint(auth, port_key, buffer_size, mode, uid, False)
    original_clear, original_sendback = reference.server_post_decrypt(wire)
    require(original_clear == upload and original_sendback is True, "reference_upload")
    require(reference.user_id == uid, "reference_principal")
    responses = [b"", upload[::-1]]
    if REFERENCE_CIPHER is not None:
        cipher = REFERENCE_CIPHER(port_key, IV)
        wire = IV + b"".join(cipher.encrypt(part) for part in chunks(wire, "mixed"))
    result = rust_call(binary, {"operation": "tcp", "mode": mode,
                               "protocol": PROTOCOL,
                               "method": METHOD, "wire": REFERENCE_CIPHER is not None,
                               "chunks_hex": [part.hex() for part in chunks(wire, style)],
                               "responses_hex": [part.hex() for part in responses], "finish_input": True})
    require(set(result) == {"received", "encoded_hex", "error"} and result["error"] is None,
            "rust_tcp_result")
    require(isinstance(result["received"], list) and result["received"], "rust_tcp_events")
    clear = []
    sendback = False
    for output in result["received"]:
        require(set(output) == {"generation", "principal", "payload_hex", "send_back"}
                and output["generation"] == 7 and isinstance(output["send_back"], bool), "rust_tcp_event")
        require(output["principal"] in (None, expected_principal(uid)), "rust_tcp_principal")
        decoded = unhex(output["payload_hex"])
        require(not decoded or output["principal"] == expected_principal(uid), "unverified_output")
        clear.append(decoded)
        sendback |= output["send_back"]
    require(b"".join(clear) == upload and sendback, "rust_upload")
    require(result["received"][-1]["principal"] == expected_principal(uid), "rust_final_principal")
    require(len(result["encoded_hex"]) == len(responses), "rust_response_count")
    response_cipher = None
    for expected, encoded in zip(responses, result["encoded_hex"]):
        response_wire = unhex(encoded)
        if REFERENCE_CIPHER is not None:
            if response_cipher is None:
                require(len(response_wire) >= len(IV), "response_nonce")
                response_cipher = REFERENCE_CIPHER(port_key, response_wire[:len(IV)])
                response_wire = response_wire[len(IV):]
            response_wire = b"".join(response_cipher.decrypt(part)
                                     for part in chunks(response_wire, "mixed"))
        decoded = b"".join(client.client_post_decrypt(part) for part in chunks(response_wire, "mixed"))
        require(decoded == expected and client.recv_buf == b"", "reference_downstream")
    return len(wire)


def udp_exchange(binary, auth, port_key, buffer_size, mode, uid, size):
    upload = payload_of_size(size)
    client = make_endpoint(auth, port_key, buffer_size, mode, uid, True)
    # Use the exact already-initialized branch. The pinned Python3 lazy branch
    # has bytes.split(str), so exercising it would silently select the port key.
    client.user_key = port_key if uid is None else client.hashfunc(USER_PASSWORDS[uid].encode("utf-8")).digest()
    client.user_id = struct.pack("<I", 0x10203040 if uid is None else uid)
    wire = client.client_udp_pre_encrypt(upload)
    reference = make_endpoint(auth, port_key, buffer_size, mode, uid, False)
    original_clear, original_uid = reference.server_udp_post_decrypt(wire)
    require(original_clear == upload and original_uid == uid, "reference_udp_upload")
    response = upload[::-1]
    if REFERENCE_CIPHER is not None:
        wire = IV + REFERENCE_CIPHER(port_key, IV).encrypt(wire)
    result = rust_call(binary, {"operation": "udp", "mode": mode,
                               "protocol": PROTOCOL,
                               "method": METHOD, "wire": REFERENCE_CIPHER is not None,
                               "packet_hex": wire.hex(), "response_hex": response.hex()})
    require(set(result) == {"generation", "principal", "payload_hex", "encoded_hex", "error"}
            and result["error"] is None and result["generation"] == 7,
            "rust_udp_result")
    require(result["principal"] == expected_principal(uid) and unhex(result["payload_hex"]) == upload,
            "rust_udp_upload")
    response_wire = unhex(result["encoded_hex"])
    if REFERENCE_CIPHER is not None:
        require(len(response_wire) >= len(IV), "udp_response_nonce")
        response_wire = REFERENCE_CIPHER(port_key, response_wire[:len(IV)]).decrypt(response_wire[len(IV):])
    require(client.client_udp_post_decrypt(response_wire) == response,
            "reference_udp_downstream")


def mark_case(name):
    global CURRENT_CASE
    CURRENT_CASE = name


def rejection_cases(binary, auth, port_key, buffer_size):
    other_protocol = ("auth_aes128_sha1" if PROTOCOL == "auth_aes128_md5"
                      else "auth_aes128_md5")
    for operation in ("tcp", "udp"):
        for reason in ("protocol", "password", "unknown_user"):
            mark_case("{}_reject_{}".format(operation, reason))
            client = make_endpoint(auth, port_key, buffer_size, 2, 901, True)
            uid = 903 if reason == "unknown_user" else 901
            password = "fixture-wrong-user-password" if reason == "password" else USER_PASSWORDS[901]
            if operation == "tcp":
                client.server_info.protocol_param = "{}:{}".format(uid, password)
                wire = client.client_pre_encrypt(b"synthetic-rejected-upload")
            else:
                # Same disclosed initialized branch used by the positive cases.
                client.user_key = client.hashfunc(password.encode("utf-8")).digest()
                client.user_id = struct.pack("<I", uid)
                wire = client.client_udp_pre_encrypt(b"synthetic-rejected-upload")
            if REFERENCE_CIPHER is not None:
                wire = IV + REFERENCE_CIPHER(port_key, IV).encrypt(wire)
            request = {"operation": operation, "mode": 2, "method": METHOD,
                       "protocol": other_protocol if reason == "protocol" else PROTOCOL,
                       "wire": REFERENCE_CIPHER is not None}
            if operation == "tcp":
                request.update(chunks_hex=[wire.hex()], responses_hex=[], finish_input=True)
            else:
                request.update(packet_hex=wire.hex(), response_hex="")
            result = rust_call(binary, request)
            require(result.get("error") is not None, "rejection_error")
            if operation == "tcp":
                require(set(result) == {"received", "encoded_hex", "error"}
                        and isinstance(result["received"], list)
                        and all(event["principal"] is None and event["payload_hex"] == ""
                                and event["send_back"] is False for event in result["received"])
                        and result["encoded_hex"] == [],
                        "rejection_no_identity_or_payload")
            else:
                require(set(result) == {"error"}, "rejection_no_identity_or_payload")
            passed(CURRENT_CASE)


def passed(name):
    print("PASS " + name, flush=True)


def run_cases(binary, auth, port_key, buffer_size):
    require(buffer_size == 32754, "effective_buffer")
    identities = ((0, None), (1, None), (1, 901), (1, 902), (2, 901), (2, 902))
    for identity, (mode, uid) in enumerate(identities):
        for size in (1, 900, 901, 8100, 8101, 32753, 32754, 32767, 65536):
            mark_case("tcp_identity_{}_size_{}".format(identity, size))
            tcp_exchange(binary, auth, port_key, buffer_size, mode, uid, size)
            passed(CURRENT_CASE)
    for identity, (mode, uid) in enumerate(((0, None), (1, 902), (2, 901))):
        for split in range(36 + (len(IV) if REFERENCE_CIPHER is not None else 0)):
            mark_case("tcp_identity_{}_header_split_{}".format(identity, split))
            tcp_exchange(binary, auth, port_key, buffer_size, mode, uid, 17, split)
        passed("tcp_identity_{}_header_splits".format(identity))
        for style in ("bytewise", "mixed"):
            mark_case("tcp_identity_{}_{}".format(identity, style))
            tcp_exchange(binary, auth, port_key, buffer_size, mode, uid, 17, style)
            passed(CURRENT_CASE)
    for identity, (mode, uid) in enumerate(((0, None), (1, 901), (1, 902), (2, 901), (2, 902))):
        for size in (0, 1, 1450, 32754, 65535 - len(IV) - 8):
            mark_case("udp_identity_{}_size_{}".format(identity, size))
            udp_exchange(binary, auth, port_key, buffer_size, mode, uid, size)
            passed(CURRENT_CASE)
    rejection_cases(binary, auth, port_key, buffer_size)


def alarm_expired(signum, frame):
    raise FixtureFailure("total_timeout")


class Arguments(argparse.ArgumentParser):
    def error(self, message):
        raise FixtureFailure("arguments_invalid")


def main():
    global DEADLINE, METHOD, PROTOCOL, IV, REFERENCE_CIPHER
    alarm_installed = False
    old_handler = None
    success = False
    try:
        parser = Arguments(description=__doc__)
        parser.add_argument("--source-root", type=Path, required=True)
        parser.add_argument("--rust-binary", type=Path, required=True)
        parser.add_argument("--method", choices=("aes-256-cfb", "chacha20-ietf"), default="aes-256-cfb")
        parser.add_argument("--protocol", choices=("auth_aes128_md5", "auth_aes128_sha1"),
                            default="auth_aes128_md5")
        parser.add_argument("--with-cipher", action="store_true")
        args = parser.parse_args()
        METHOD = args.method
        PROTOCOL = args.protocol
        IV = bytes([7]) * (12 if METHOD == "chacha20-ietf" else 16)
        require(not args.with_cipher or METHOD == "chacha20-ietf", "wire_method")
        require(os.name == "posix" and hasattr(signal, "setitimer"), "posix_required")
        binary = args.rust_binary.resolve(strict=True)
        require(binary.is_file() and os.access(binary, os.X_OK), "rust_binary")
        openssl_path = shutil.which("openssl")
        require(openssl_path is not None, "openssl_required")
        openssl_binary = Path(openssl_path).resolve(strict=True)
        DEADLINE = time.monotonic() + RUN_SECONDS
        old_handler = signal.signal(signal.SIGALRM, alarm_expired)
        signal.setitimer(signal.ITIMER_REAL, RUN_SECONDS)
        alarm_installed = True
        mark_case("source_manifest")
        sources = verify_sources(args.source_root)
        passed(CURRENT_CASE)
        if args.with_cipher:
            mark_case("legacy_chacha_adapter_with_libsodium")
            REFERENCE_CIPHER = make_chacha_reference(sources["shadowsocks/crypto/sodium.py"])
            passed(CURRENT_CASE)
        mark_case("upstream_load_without_configuration")
        auth, port_key, buffer_size = load_reference(sources, openssl_binary)
        passed(CURRENT_CASE)
        run_cases(binary, auth, port_key, buffer_size)
        success = True
    except FixtureFailure as failure:
        # All FixtureFailure messages above are fixed categories, never inputs.
        print("FAIL " + CURRENT_CASE + " " + str(failure), flush=True)
    except (Exception, KeyboardInterrupt):
        # No exception text, path, credential, user id, payload or wire output.
        print("FAIL " + CURRENT_CASE, flush=True)
    finally:
        if alarm_installed:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, old_handler)
    if success:
        passed("upstream_auth_interop_" + PROTOCOL)
        passed("upstream_auth_interop_all")
    return 0 if success else 1


if __name__ == "__main__":
    sys.exit(main())
