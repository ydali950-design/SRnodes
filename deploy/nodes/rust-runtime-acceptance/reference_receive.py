#!/usr/bin/env python3
"""Offline synthetic AES receive chain using pinned legacy parsers and libcrypto.

No network, configuration import, raw output, key arguments, or file writes.
The only compatibility adapter is the legacy Encryptor CBC interface; the
authentication and obfuscation source bytes are executed unchanged after hashing.
"""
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
from pathlib import Path
import resource
import struct
import sys
import types


MAX_WIRE = 2 * 1024 * 1024
MAX_JSON = 5 * 1024 * 1024
PATTERN = b"aes256-fixture-payload-"
IMAGE_DIGEST = "sha256:82ad4d5c3aa3499ab137f6a7c95d2842a9ab6e9467ef2dee6620c1f9eaddd531"
MODULE_FILES = {
    "shadowsocks": "shadowsocks/__init__.py",
    "shadowsocks.obfsplugin": "shadowsocks/obfsplugin/__init__.py",
    "shadowsocks.obfsplugin.auth": "shadowsocks/obfsplugin/auth.py",
    "shadowsocks.obfsplugin.obfs_tls": "shadowsocks/obfsplugin/obfs_tls.py",
    "shadowsocks.obfsplugin.plain": "shadowsocks/obfsplugin/plain.py",
    "shadowsocks.common": "shadowsocks/common.py",
    "shadowsocks.lru_cache": "shadowsocks/lru_cache.py",
}
FORBIDDEN_MODULES = {"configloader", "apiconfig", "userapiconfig", "importloader"}


class ReferenceFailure(Exception):
    pass


def require(condition, reason):
    if not condition:
        raise ReferenceFailure(reason)


def verify_sources(root):
    manifest = json.loads(Path(__file__).with_name("reference-manifest.json").read_text(encoding="utf-8"))
    require(manifest["imageDigest"] == IMAGE_DIGEST, "reference_manifest_invalid")
    require(set(manifest["files"]) == set(MODULE_FILES.values()) | {"shadowsocks/encrypt.py"},
            "reference_manifest_invalid")
    root = root.resolve(strict=True)
    sources = {}
    for relative, digest in manifest["files"].items():
        path = root / relative
        resolved = path.resolve(strict=True)
        require(resolved == path and root in resolved.parents and resolved.is_file()
                and resolved.stat().st_size <= 2 * 1024 * 1024, "reference_source_invalid")
        data = resolved.read_bytes()
        require(hashlib.sha256(data).hexdigest() == digest, "reference_source_hash")
        sources[relative] = data
    return sources


class VerifiedLoader(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    def __init__(self, sources):
        self.sources = sources

    def find_spec(self, fullname, path=None, target=None):
        if fullname in FORBIDDEN_MODULES:
            raise ReferenceFailure("reference_configuration_forbidden")
        if fullname == "shadowsocks" or fullname.startswith("shadowsocks."):
            require(fullname in MODULE_FILES, "reference_import_forbidden")
            return importlib.util.spec_from_loader(
                fullname, self, is_package=MODULE_FILES[fullname].endswith("/__init__.py"))
        return None

    def create_module(self, spec):
        return None

    def exec_module(self, module):
        relative = MODULE_FILES[module.__spec__.name]
        exec(compile(self.sources[relative], "<verified-reference>", "exec"), module.__dict__)


class EvpCipher:
    """Thin caller of the system OpenSSL EVP implementation, no crypto logic."""
    def __init__(self, library, method, key, iv):
        self.library, self.context = library, None
        cipher = library.EVP_get_cipherbyname(method)
        require(bool(cipher), "reference_cipher_unavailable")
        self.context = library.EVP_CIPHER_CTX_new()
        require(bool(self.context), "reference_cipher_initialization")
        if library.EVP_CipherInit_ex(self.context, cipher, None, key, iv, 0) != 1:
            self.close()
            raise ReferenceFailure("reference_cipher_initialization")

    def update(self, data):
        require(len(data) <= MAX_WIRE, "reference_cipher_input_limit")
        output = ctypes.create_string_buffer(len(data) + 32)
        size = ctypes.c_int(0)
        require(self.library.EVP_CipherUpdate(self.context, output, ctypes.byref(size), data, len(data)) == 1,
                "reference_cipher_failed")
        require(0 <= size.value <= len(output), "reference_cipher_output_limit")
        return output.raw[:size.value]

    def close(self):
        if self.context:
            self.library.EVP_CIPHER_CTX_free(self.context)
            self.context = None

    def __del__(self):
        self.close()


def crypto_library():
    name = ctypes.util.find_library("crypto")
    require(name is not None, "reference_libcrypto_missing")
    library = ctypes.CDLL(name)
    library.EVP_get_cipherbyname.argtypes = (ctypes.c_char_p,)
    library.EVP_get_cipherbyname.restype = ctypes.c_void_p
    library.EVP_CIPHER_CTX_new.argtypes = ()
    library.EVP_CIPHER_CTX_new.restype = ctypes.c_void_p
    library.EVP_CipherInit_ex.argtypes = (ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                                        ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int)
    library.EVP_CipherInit_ex.restype = ctypes.c_int
    library.EVP_CipherUpdate.argtypes = (ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int),
                                       ctypes.c_char_p, ctypes.c_int)
    library.EVP_CipherUpdate.restype = ctypes.c_int
    library.EVP_CIPHER_CTX_free.argtypes = (ctypes.c_void_p,)
    library.EVP_CIPHER_CTX_free.restype = None
    return library


def load_reference(sources, now, library):
    require(not any(name == "shadowsocks" or name.startswith("shadowsocks.")
                    or name in FORBIDDEN_MODULES for name in sys.modules), "reference_preloaded")
    definitions = [node for node in ast.parse(sources["shadowsocks/encrypt.py"]).body
                   if isinstance(node, ast.FunctionDef) and node.name == "EVP_BytesToKey"]
    require(len(definitions) == 1, "reference_evp_definition")
    scope = {"hashlib": hashlib, "cached_keys": {}}
    exec(compile(ast.Module(body=definitions, type_ignores=[]), "<verified-evp>", "exec"), scope)
    evp = scope["EVP_BytesToKey"]

    class CbcAdapter:
        def __init__(self, password, method, crypto_path=None, iv=None):
            require(method == "aes-128-cbc" and isinstance(password, bytes)
                    and crypto_path is None and iv is None, "reference_cbc_request")
            self.key = evp(password, 16, 16)[0]

        def decrypt(self, data):
            # Exact legacy server call: zero IV + one CBC block + dummy byte.
            require(len(data) == 33 and data[:16] == bytes(16) and data[-1:] == b"\0",
                    "reference_cbc_request")
            cipher = EvpCipher(library, b"aes-128-cbc", self.key, bytes(16))
            try:
                clear = cipher.update(data[16:])
                require(len(clear) == 16, "reference_cbc_output")
                return clear
            finally:
                cipher.close()

    def forbidden(*args, **kwargs):
        raise ReferenceFailure("reference_configuration_forbidden")

    def audit(event, args):
        if event.startswith("socket."):
            raise ReferenceFailure("reference_network_forbidden")

    sys.dont_write_bytecode = True
    sys.addaudithook(audit)
    config = types.ModuleType("configloader")
    config.load_config = config.get_config = forbidden
    sys.modules["configloader"] = config
    collections.MutableMapping = collections.abc.MutableMapping
    sys.meta_path.insert(0, VerifiedLoader(sources))
    encrypt = types.ModuleType("shadowsocks.encrypt")
    encrypt.Encryptor = CbcAdapter
    sys.modules["shadowsocks.encrypt"] = encrypt
    logging.disable(logging.CRITICAL)
    package = importlib.import_module("shadowsocks")
    package.encrypt = encrypt
    auth = importlib.import_module("shadowsocks.obfsplugin.auth")
    obfs = importlib.import_module("shadowsocks.obfsplugin.obfs_tls")
    fixed_time = types.SimpleNamespace(time=lambda: now)
    for module in (auth, obfs, sys.modules["shadowsocks.lru_cache"]):
        module.time = fixed_time
    return auth, obfs, evp


def validate_request(request):
    require(isinstance(request, dict) and set(request) == {
        "password", "port", "target_port", "unix_seconds", "wire_hex", "chunks"}, "reference_request_invalid")
    password = request["password"]
    require(isinstance(password, str) and len(password) == 48
            and all(value in "0123456789abcdef" for value in password), "reference_request_invalid")
    for name, upper in (("port", 65535), ("target_port", 65535), ("unix_seconds", (1 << 32) - 1)):
        require(type(request[name]) is int and 0 < request[name] <= upper, "reference_request_invalid")
    text, chunks = request["wire_hex"], request["chunks"]
    require(isinstance(text, str) and 0 < len(text) <= MAX_WIRE * 2 and len(text) % 2 == 0
            and all(value in "0123456789abcdef" for value in text), "reference_request_invalid")
    require(isinstance(chunks, list) and 0 < len(chunks) <= 4096
            and all(type(size) is int and 0 < size <= 65536 for size in chunks)
            and sum(chunks) == len(text) // 2, "reference_request_invalid")
    return bytes.fromhex(text)


def receive(request, sources):
    wire = validate_request(request)
    library = crypto_library()
    auth_module, obfs_module, evp = load_reference(sources, request["unix_seconds"], library)
    key = evp(request["password"].encode("ascii"), 32, 16)[0]
    obfs = obfs_module.tls_ticket_auth("tls1.2_ticket_auth")
    obfs.set_server_info(types.SimpleNamespace(data=obfs.init_data(), key=key, obfs_param="", overhead=14))
    auth = auth_module.create_auth_aes128_md5("auth_aes128_md5")
    auth.set_server_info(types.SimpleNamespace(
        data=auth.init_data(), protocol_param="", users={}, is_multi_user=0,
        recv_iv=b"", iv=bytes(16), key=key, tcp_mss=1460, buffer_size=32754,
        update_user_func=lambda uid: None, client="127.0.0.1", client_port=0))
    expected = b"\x01\x7f\0\0\1" + struct.pack("!H", request["target_port"]) + PATTERN * 8192
    returned = submitted = 0
    first_difference = reason = None
    failure_kind = "none"
    input_finished = False
    iv_buffer = bytearray()
    cipher = None
    stage = "obfs_receive"
    try:
        for size in request["chunks"]:
            part = wire[submitted:submitted + size]
            submitted += size
            stage = "obfs_receive"
            decoded = obfs.server_decode(part)
            if obfs.handshake_status == -1:
                reason = "reference_obfs_rejected"
                failure_kind = "protocol_rejected"
                break
            require(type(decoded) is tuple and len(decoded) in (3, 4), "reference_obfs_shape")
            encrypted, need_decrypt, send_back = decoded[:3]
            if send_back:
                stage = "obfs_control"
                obfs.server_encode(b"")
            if not need_decrypt or not encrypted:
                continue
            stage = "cipher"
            if cipher is None:
                iv_buffer.extend(encrypted)
                if len(iv_buffer) < 16:
                    continue
                iv = bytes(iv_buffer[:16])
                encrypted = bytes(iv_buffer[16:])
                iv_buffer.clear()
                auth.server_info.recv_iv = iv
                cipher = EvpCipher(library, b"aes-256-cfb", key, iv)
            clear = cipher.update(encrypted)
            stage = "auth_receive"
            decoded, send_back = auth.server_post_decrypt(clear)
            if auth.raw_trans:
                reason = "reference_auth_rejected"
                failure_kind = "protocol_rejected"
                break
            if send_back:
                stage = "auth_control"
                auth.server_pre_encrypt(b"")
            for index, byte in enumerate(decoded):
                position = returned + index
                if first_difference is None and (position >= len(expected) or expected[position] != byte):
                    first_difference = position
            returned += len(decoded)
            require(returned <= MAX_WIRE, "reference_output_limit")
        if reason is None:
            if cipher is None or not auth.has_recv_header or obfs.recv_buffer or auth.recv_buf:
                reason = "reference_input_incomplete"
                failure_kind = "input_incomplete"
            else:
                input_finished = True
    except ReferenceFailure:
        raise
    except Exception as error:
        if (stage == "obfs_receive" and type(error) is Exception
                and error.args in (("server_decode appdata error",), ("server_decode data error",))):
            reason, failure_kind = "reference_obfs_rejected", "protocol_rejected"
        elif stage == "auth_receive" and auth.raw_trans:
            reason, failure_kind = "reference_auth_rejected", "protocol_rejected"
        else:
            reason = {"obfs_receive": "reference_obfs_exception", "obfs_control": "reference_control_exception",
                      "cipher": "reference_cipher_exception", "auth_receive": "reference_auth_exception",
                      "auth_control": "reference_control_exception"}[stage]
            failure_kind = "fixture_failed"
    finally:
        if cipher is not None:
            cipher.close()
    matched = min(returned, len(expected)) if first_difference is None else first_difference
    accepted = reason is None and returned == len(expected) and first_difference is None
    if failure_kind == "none" and not accepted:
        failure_kind = "content_mismatch" if first_difference is not None else "content_incomplete"
    return {"status": "fixture_failed" if failure_kind == "fixture_failed" else "accepted" if accepted else "rejected",
            "reason": reason, "failure_kind": failure_kind,
            "wire_bytes": len(wire), "submitted_bytes": submitted,
            "returned_plaintext_bytes": returned, "matching_plaintext_bytes": matched,
            "payload_bytes_verified": min(max(matched - 7, 0), len(PATTERN) * 8192),
            "first_difference": first_difference,
            "first_missing": returned if returned < len(expected) else None,
            "input_finished": input_finished}


def main():
    result = {"status": "fixture_failed", "reason": "reference_fixture_failed", "failure_kind": "fixture_failed"}
    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        parser = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
        parser.add_argument("--source-root", type=Path, required=True)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            args = parser.parse_args()
            sources = verify_sources(args.source_root)
            data = sys.stdin.buffer.read(MAX_JSON + 1)
            require(len(data) <= MAX_JSON, "reference_request_limit")
            result = receive(json.loads(data), sources)
    except BaseException:
        pass
    print(json.dumps(result, separators=(",", ":")))
    return 2 if result["status"] == "fixture_failed" else 0


if __name__ == "__main__":
    sys.exit(main())
