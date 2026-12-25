#!/usr/bin/env python3
"""Real runtime/Mihomo DNS sidecar proof in an existing loopback-only namespace."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import socket
import stat
import struct
import sys
import threading
import time

from run import (Failure, Fixture, HEALTH_FIELDS, NODE_ID, USER_AGENT, json_bytes,
                 private_write, recv_exact, require, socks_reply)


class SafeParser(argparse.ArgumentParser):
    def error(self, message):
        raise Failure("arguments")


def prepare_output(path):
    require(sys.platform == "linux" and os.geteuid() == 0, "linux_root_required")
    path = path.absolute()
    require(not path.exists() and not path.is_symlink(), "output_must_be_new")
    for parent in (path.parent, *path.parent.parents):
        info = parent.lstat()
        require(stat.S_ISDIR(info.st_mode) and not parent.is_symlink()
                and info.st_uid == 0 and not info.st_mode & 0o022,
                "output_ancestor_permissions")
    path.mkdir(mode=0o700)
    return path


def executable(path):
    path = path.resolve(strict=True)
    require(path.is_file() and os.access(path, os.X_OK), "executable_required")
    return path


def rewrite_private(path, data):
    if isinstance(data, str):
        data = data.encode()
    before = path.lstat()
    fd = os.open(path, os.O_WRONLY | os.O_NOFOLLOW)
    try:
        actual = os.fstat(fd)
        require(stat.S_ISREG(actual.st_mode) and actual.st_uid == 0 and actual.st_nlink == 1
                and stat.S_IMODE(actual.st_mode) == 0o600
                and (before.st_dev, before.st_ino) == (actual.st_dev, actual.st_ino),
                "private_file_identity")
        os.ftruncate(fd, 0)
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(data)
            stream.flush()
            os.fsync(fd)
    finally:
        os.close(fd)


def dns_text(address):
    return 'DNS1 = "' + address + '"\nDNS2 = "' + address + '"\n'


def query_question(data):
    """RFC 1035 question; accept one uncompressed name and optional OPT data."""
    require(12 <= len(data) <= 4096, "dns_query_size")
    ident, flags, questions, answers, authority, additional = struct.unpack("!6H", data[:12])
    require(flags & 0xf800 == 0 and questions == 1 and answers == 0 and authority == 0
            and additional <= 1, "dns_query_header")
    offset, labels = 12, []
    while True:
        require(offset < len(data), "dns_query_name_boundary")
        length = data[offset]
        offset += 1
        if length == 0:
            break
        require(length <= 63 and offset + length <= len(data), "dns_query_label")
        labels.append(data[offset:offset + length].decode("ascii"))
        offset += length
        require(offset - 12 <= 254, "dns_query_name_size")
    require(labels and offset + 4 <= len(data), "dns_query_question")
    kind, qclass = struct.unpack("!HH", data[offset:offset + 4])
    end = offset + 4
    if additional:
        require(end + 11 <= len(data) and data[end] == 0, "dns_query_opt_name")
        opt_type, _, _, size = struct.unpack("!HHIH", data[end + 1:end + 11])
        require(opt_type == 41 and end + 11 + size == len(data), "dns_query_opt_record")
    else:
        require(end == len(data), "dns_query_trailing_data")
    # DNS names are case-insensitive (RFC 1035 2.3.3); keep wire case in replies.
    return ident, flags, ".".join(labels).lower(), kind, qclass, data[12:end]


class DnsServer:
    """Only replies to predeclared fixture names; never forwards a request."""
    def __init__(self, fixture, label, address, answers, drop_aaaa=False):
        self.fixture, self.label, self.answers = fixture, label, answers
        self.drop_aaaa = drop_aaaa
        self.cancel = threading.Event()
        self.errors = []
        self.thread = None
        self.stream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            self.stream.bind((address, 53))
            self.stream.settimeout(0.2)
            self.thread = threading.Thread(target=self.loop, daemon=True)
            self.thread.start()
        except BaseException:
            self.stream.close()
            raise

    def loop(self):
        while not self.cancel.is_set():
            try:
                data, peer = self.stream.recvfrom(4097)
            except socket.timeout:
                continue
            except OSError:
                if not self.cancel.is_set():
                    self.errors.append("dns_receive_failed")
                return
            try:
                ident, flags, name, kind, qclass, question = query_question(data)
                recognized = name in self.answers and qclass == 1 and kind in (1, 28)
                self.fixture.record("dns_query", resolver=self.label,
                                    test=self.answers[name][0] if name in self.answers else "unknown",
                                    qtype=kind, recognized=recognized,
                                    response_sent=not (kind == 28 and self.drop_aaaa))
                if kind == 28 and self.drop_aaaa:
                    continue
                addresses = self.answers[name][1] if recognized and kind == 1 else ()
                body = b"".join(b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 0, 4)
                                + socket.inet_aton(address) for address in addresses)
                header = struct.pack("!6H", ident, 0x8400 | (flags & 0x0100)
                                     | (0 if recognized else 3), 1, len(addresses), 0, 0)
                self.stream.sendto(header + question + body, peer)
            except Exception as error:
                self.errors.append(str(error) if isinstance(error, Failure) else "dns_handler_failed")

    def close(self):
        self.cancel.set()
        self.stream.close()
        if self.thread:
            self.thread.join(timeout=3)
            if self.thread.is_alive():
                self.errors.append("dns_thread_alive")
        return not self.errors


def domain_echo(fixture, client_name, domain, payload, timeout=12):
    """RFC 1928 CONNECT with ATYP=3; Mihomo carries the unresolved name."""
    info = fixture.client_info[client_name]
    host = domain.encode("ascii")
    require(0 < len(host) <= 255, "socks_domain_length")
    started = time.perf_counter()
    with socket.create_connection(("127.0.0.1", info["port"]), timeout=timeout) as stream:
        stream.settimeout(timeout)
        stream.sendall(b"\x05\x01\x00")
        require(recv_exact(stream, 2) == b"\x05\x00", "socks_negotiation")
        stream.sendall(b"\x05\x01\x00\x03" + bytes((len(host),)) + host
                       + struct.pack("!H", fixture.targets[info["uid"]]["tcp"]))
        socks_reply(stream)
        stream.sendall(payload)
        require(recv_exact(stream, len(payload)) == payload, "domain_echo_payload")
    return (time.perf_counter() - started) * 1000


def launch_runtime(fixture, name):
    fixture.runtime = fixture.spawn(name, [str(fixture.binary), "run", "--config", str(fixture.config)],
                                    env=fixture.env)
    fixture.wait(lambda: fixture.ready(), "dns_runtime_ready", seconds=18)
    return fixture.runtime.pid


def cleanup_fixture(fixture, servers):
    errors = []
    if fixture is not None:
        try:
            if fixture.runtime is not None:
                fixture.stop(fixture.runtime, seconds=45)
        except Exception:
            errors.append("runtime_cleanup_failed")
        try:
            if not fixture.cleanup():
                errors.append("fixture_cleanup_failed")
        except Exception:
            errors.append("fixture_cleanup_exception")
    for server in servers:
        try:
            if not server.close():
                errors.extend(server.errors)
        except Exception:
            errors.append("dns_cleanup_exception")
    if fixture is not None:
        fixture.result["dns_cleanup_errors"] = errors
        fixture.result["cleanup_completed"] = not errors
        try:
            logs = b"\n".join(path.read_bytes() for path in fixture.output.rglob("*.log"))
            fixture.check("dns_logs_redact_api_url_token_proxy_password_and_response_body",
                          all(value.encode() not in logs for value in fixture.sensitive))
            runtime_paths = list(fixture.output.glob("runtime*.stderr.log"))
            runtime_logs = b"\n".join(path.read_bytes() for path in runtime_paths)
            runtime_private = ("127.0.0.2", "127.0.0.3", "127.0.0.4", "127.0.0.5",
                               *(name for server in servers for name in server.answers))
            fixture.check("dns_runtime_logs_redact_test_domains_and_resolver_addresses",
                          bool(runtime_paths)
                          and all(value.encode() not in runtime_logs for value in runtime_private))
            requests = fixture.event_list("request")
            fixture.check("dns_exact_api_contract_and_branded_agent",
                          bool(requests) and all(event["contract"] and event["user_agent"] == USER_AGENT
                                                for event in requests)
                          and not fixture.event_list("contract_error"))
            queries = fixture.event_list("dns_query")
            fixture.check("dns_only_expected_questions", bool(queries)
                          and all(event["recognized"] for event in queries))
        except Exception:
            errors.append("final_contract_or_redaction")
        if errors:
            fixture.result["status"] = "failed"
        fixture.result["dns_cleanup_errors"] = errors
        fixture.result["cleanup_completed"] = not errors
        fixture.result["finished"] = time.time()
        try:
            fixture.save()
        except Exception:
            errors.append("result_save_failed")
            fixture.result.update(status="failed", cleanup_completed=False)
    return not errors


def execute(fixture, servers):
    fixture.setup()
    fixture.phase = "dns_sidecar_setup"
    config = json.loads(fixture.config.read_bytes())
    config.update(DNS1="127.0.0.4", DNS2="127.0.0.5")
    rewrite_private(fixture.config, json_bytes(config))
    original = fixture.config.read_bytes()
    names = {"sidecar-one.fixture.test": ("first", ("127.0.0.1",)),
             "sidecar-two.fixture.test": ("second", ("127.0.0.1",))}
    for label, address in (("first", "127.0.0.2"), ("second", "127.0.0.3")):
        servers.append(DnsServer(fixture, label, address, names))
    sidecar = fixture.config.with_name("DNS.toml")
    private_write(sidecar, dns_text("127.0.0.2"))
    for reservation in fixture.reservations:
        for stream in reservation:
            stream.close()
    first_pid = launch_runtime(fixture, "runtime")
    fixture.start_client("dns", fixture.rows[0])
    client_pid = fixture.client_info["dns"]["process"].pid
    marker = fixture.mark()
    elapsed = domain_echo(fixture, "dns", "sidecar-one.fixture.test", b"first-dns-sidecar-echo")
    queries = fixture.event_list("dns_query", marker)
    fixture.check("sidecar_overrides_different_json_dns_with_real_query_and_echo",
                  any(event["resolver"] == "first" and event["test"] == "first" and event["qtype"] == 1
                      for event in queries) and all(event["resolver"] == "first" for event in queries),
                  query_count=len(queries), echo_ms=elapsed)

    fixture.phase = "dns_sidecar_restart"
    rewrite_private(sidecar, dns_text("127.0.0.3"))
    fixture.stop(fixture.runtime, seconds=45)
    fixture.check("first_runtime_stopped", fixture.runtime.returncode == 0)
    second_pid = launch_runtime(fixture, "runtime-second")
    marker = fixture.mark()
    elapsed = domain_echo(fixture, "dns", "sidecar-two.fixture.test", b"second-dns-sidecar-echo")
    queries = fixture.event_list("dns_query", marker)
    fixture.check("runtime_only_restart_uses_second_dns_for_uncached_domain",
                  first_pid != second_pid and client_pid == fixture.client_info["dns"]["process"].pid
                  and any(event["resolver"] == "second" and event["test"] == "second" and event["qtype"] == 1
                          for event in queries)
                  and all(event["resolver"] == "second" for event in queries),
                  query_count=len(queries), echo_ms=elapsed, mihomo_restarted=False)

    fixture.phase = "dns_invalid_file_boundary"
    healthy_pid = fixture.runtime.pid
    saved = sidecar.read_bytes()
    try:
        rewrite_private(sidecar, 'DNS1 = "invalid-ip"\nDNS2 = "127.0.0.3"\n')
        for verb in ("check", "run"):
            name = "invalid_dns_" + verb
            fixture.command(name, [str(fixture.binary), verb, "--config", str(fixture.config)],
                            env=fixture.env, expected=1, seconds=5)
            require((fixture.output / (name + ".stderr.log")).read_bytes()
                    == b"event=command_failed stage=configuration reason=runtime_dns_config_invalid\n",
                    "invalid_dns_exact_configuration_rejection")
        identity = fixture.command("invalid_dns_identity", [str(fixture.binary), "identity", "--config",
                                   str(fixture.config)], env=fixture.env)
        require(identity == (str(NODE_ID) + "\n" + hashlib.sha256(fixture.url.encode()).hexdigest()
                             + "\n").encode(), "invalid_dns_identity_contract")
        health = json.loads(fixture.command("invalid_dns_health", [str(fixture.binary), "health", "--config",
                                           str(fixture.config)], env=fixture.env))
        fixture.check("invalid_file_rejects_run_check_without_blocking_identity_health",
                      type(health) is dict and set(health) == HEALTH_FIELDS and health["ready"]
                      and not health["shutting_down"] and fixture.runtime.pid == healthy_pid
                      and fixture.runtime.poll() is None)
    finally:
        rewrite_private(sidecar, saved)
    fixture.command("restored_dns_check", [str(fixture.binary), "check", "--config", str(fixture.config)],
                    env=fixture.env)
    fixture.check("dns_json_unchanged_and_sidecar_restored",
                  fixture.config.read_bytes() == original and sidecar.read_bytes() == saved
                  and bool(fixture.ready()))


def main():
    os.umask(0o077)
    fixture, output, servers = None, None, []

    def terminate(signum, frame):
        raise InterruptedError("dns_test_termination")

    signal.signal(signal.SIGTERM, terminate)
    signal.signal(signal.SIGINT, terminate)
    try:
        parser = SafeParser(allow_abbrev=False, add_help=False)
        for name in ("binary", "client", "output"):
            parser.add_argument("--" + name, type=Path, required=True)
        args = parser.parse_args()
        binary, client = executable(args.binary), executable(args.client)
        output = prepare_output(args.output)
        fixture = Fixture(binary, client, output)
        fixture.result["scope"] = "isolated_loopback_actual_mihomo_dns_sidecar"
        execute(fixture, servers)
        fixture.result["status"] = "passed"
    except BaseException as error:
        if fixture is not None:
            fixture.result.update(status="failed", failed_stage=fixture.phase,
                                  failure_type=type(error).__name__)
            if isinstance(error, Failure):
                fixture.result["failure_code"] = str(error)
        elif output is not None:
            private_write(output / "failure.json", json_bytes({"status": "failed",
                          "failure_type": type(error).__name__}))
    finally:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        cleanup_fixture(fixture, servers)
    passed = fixture is not None and fixture.result["status"] == "passed"
    print("PASSED dns_sidecar_acceptance" if passed else "FAILED dns_sidecar_acceptance")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
