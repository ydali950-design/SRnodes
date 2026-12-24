#!/usr/bin/env python3
"""Remote-only CLI regression fixture; requires an already isolated Linux netns."""

import argparse
import json
import os
from pathlib import Path, PurePosixPath
import re
import selectors
import shutil
import signal
import socket
import struct
import subprocess
import sys
import time


DOMAIN = b"resolver-fixture.invalid"
TOKEN = b"dns-cli-synthetic-private-key"
QUERY_NAME = b"\x10resolver-fixture\x07invalid\x00"
RESOLV_CONF = b"nameserver 127.0.0.1\noptions timeout:30 attempts:2\n"
CLI_ENV = {
    "WEBAPI_URL": "https://" + DOMAIN.decode("ascii"),
    "WEBAPI_TOKEN": TOKEN.decode("ascii"),
    "NODE_ID": "17",
}
TOTAL_SECONDS = 45.0
CLEANUP_SECONDS = 2.0
DNS_SECONDS = 5.0
SIGNAL_SECONDS = 2.0
TIMEOUT_SECONDS = 13.0
MAX_OUTPUT_BYTES = 64 * 1024


class FixtureFailure(Exception):
    """Only fixed, non-sensitive error categories cross the reporting boundary."""


def require(condition, code):
    if not condition:
        raise FixtureFailure(code)


class Arguments(argparse.ArgumentParser):
    def error(self, message):
        raise FixtureFailure("arguments_invalid")


class Budget:
    def __init__(self):
        self.started = time.monotonic()
        self.end = self.started + TOTAL_SECONDS

    def remaining(self):
        remaining = self.end - CLEANUP_SECONDS - time.monotonic()
        require(remaining > 0, "total_budget_exhausted")
        return remaining

    def elapsed_ms(self):
        return round((time.monotonic() - self.started) * 1000)


def absolute_path(value):
    path = PurePosixPath(value)
    require(path.is_absolute() and ".." not in path.parts, "path_invalid")
    return path


def inside_root(root, value):
    supplied = absolute_path(value)
    resolved = (root / str(supplied).lstrip("/")).resolve(strict=True)
    require(resolved != root and root in resolved.parents, "path_outside_rootfs")
    return resolved


def command_json(argv, budget):
    completed = subprocess.run(
        argv,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=min(2.0, budget.remaining()),
        check=False,
    )
    require(completed.returncode == 0, "network_inventory_failed")
    require(len(completed.stdout) <= MAX_OUTPUT_BYTES, "network_inventory_too_large")
    try:
        return json.loads(completed.stdout)
    except (UnicodeError, ValueError):
        raise FixtureFailure("network_inventory_invalid") from None


def preflight(args, budget):
    require(sys.platform == "linux" and os.geteuid() == 0, "linux_root_required")
    require(os.environ.get("JZ_DNS_ISOLATED_FIXTURE") == "1", "isolation_marker_missing")
    ip = shutil.which("ip")
    chroot = shutil.which("chroot")
    require(ip is not None and chroot is not None, "required_command_missing")
    interfaces = command_json([ip, "-j", "address", "show"], budget)
    require(isinstance(interfaces, list) and len(interfaces) == 1, "network_not_isolated")
    loopback = interfaces[0]
    require(
        isinstance(loopback, dict)
        and loopback.get("ifname") == "lo"
        and {"UP", "LOOPBACK"}.issubset(loopback.get("flags", [])),
        "loopback_not_ready",
    )
    for family in ("-4", "-6"):
        routes = command_json([ip, "-j", family, "route", "show", "table", "main"], budget)
        require(routes == [], "network_routes_present")
    root = Path(str(absolute_path(args.rootfs))).resolve(strict=True)
    require(root != Path("/") and root.is_dir(), "rootfs_invalid")
    for binary in (args.before_binary, args.after_binary):
        target = inside_root(root, binary)
        require(target.is_file() and os.access(target, os.X_OK), "binary_not_executable")
    resolver = inside_root(root, "/etc/resolv.conf")
    with resolver.open("rb") as stream:
        require(stream.read(len(RESOLV_CONF) + 1) == RESOLV_CONF, "resolver_config_invalid")
    return root, chroot


def is_fixture_query(data):
    if len(data) < 12 + len(QUERY_NAME) + 4:
        return False
    _, flags, questions, _, _, _ = struct.unpack_from("!6H", data)
    if flags & 0xF800 or questions != 1:
        return False
    end = 12 + len(QUERY_NAME)
    if data[12:end] != QUERY_NAME:
        return False
    query_type, query_class = struct.unpack_from("!HH", data, end)
    return query_type in (1, 28) and query_class == 1


class RunningCase:
    """Owns one unreaped direct child; never searches for or signals other PIDs."""

    def __init__(self, child, dns_socket, record, budget):
        self.child = child
        self.socket = dns_socket
        self.record = record
        self.budget = budget
        self.output = {"stdout": bytearray(), "stderr": bytearray()}
        self.selector = selectors.DefaultSelector()
        try:
            self.selector.register(dns_socket, selectors.EVENT_READ, "dns")
            for name, stream in (("stdout", child.stdout), ("stderr", child.stderr)):
                os.set_blocking(stream.fileno(), False)
                self.selector.register(stream, selectors.EVENT_READ, name)
        except BaseException:
            self.selector.close()
            raise

    def pump(self, seconds):
        wait = min(max(0.0, seconds), 0.05, self.budget.remaining())
        for key, _ in self.selector.select(wait):
            if key.data == "dns":
                data, peer = self.socket.recvfrom(65535)
                if peer[0] == "127.0.0.1" and is_fixture_query(data):
                    self.record["dns_query_count"] += 1
                # Never send a DNS response, even for unrelated questions.
            else:
                data = os.read(key.fd, 8192)
                if not data:
                    self.selector.unregister(key.fileobj)
                    continue
                output = self.output[key.data]
                require(len(output) + len(data) <= MAX_OUTPUT_BYTES, "cli_output_too_large")
                output.extend(data)

    def wait_dns(self, started):
        end = started + DNS_SECONDS
        while self.record["dns_query_count"] == 0:
            require(self.child.poll() is None, "cli_exited_before_dns")
            require(time.monotonic() < end, "dns_query_not_observed")
            self.pump(end - time.monotonic())
        self.record["dns_observed_ms"] = round((time.monotonic() - started) * 1000)

    def wait_exit(self, end):
        while self.child.poll() is None:
            require(time.monotonic() < end, "cli_exit_deadline_exceeded")
            self.pump(end - time.monotonic())
        # The direct child has exited; drain its pipes without waiting for DNS.
        while len(self.selector.get_map()) > 1:
            require(time.monotonic() < end, "cli_output_deadline_exceeded")
            self.pump(0)
        return self.child.returncode

    def check_output(self, reason):
        output = bytes(self.output["stdout"] + self.output["stderr"])
        for private in (DOMAIN, TOKEN, b"https://", b"127.0.0.1", b"::1", b"key="):
            require(private not in output, "cli_output_not_redacted")
        require(not self.output["stdout"], "cli_stdout_unexpected")
        pattern = rb"stage=api_ping result=failed elapsed_ms=[0-9]+ reason=" + reason.encode("ascii")
        require(re.fullmatch(pattern, bytes(self.output["stderr"]).strip()) is not None, "cli_reason_mismatch")

    def close(self):
        try:
            if self.child.poll() is None:
                # Popen checks this owned child's unreaped status before kill.
                self.child.kill()
            timeout = max(0.001, min(CLEANUP_SECONDS, self.budget.end - time.monotonic()))
            self.child.wait(timeout=timeout)
        finally:
            self.selector.close()
            self.child.stdout.close()
            self.child.stderr.close()


def drain_dns(dns_socket, budget):
    # Every previous case has been killed/reaped before queued datagrams drain.
    while True:
        budget.remaining()
        try:
            dns_socket.recvfrom(65535)
        except BlockingIOError:
            return


def run_case(name, binary, stop_signal, root, chroot, dns_socket, budget, report):
    drain_dns(dns_socket, budget)
    budget.remaining()
    record = {"phase": name, "result": "running", "dns_query_count": 0}
    report["cases"].append(record)
    report["phase"] = name + "_dns_wait"
    started = time.monotonic()
    child = subprocess.Popen(
        [chroot, str(root), binary, "check-api"],
        env=CLI_ENV,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    case = None
    try:
        case = RunningCase(child, dns_socket, record, budget)
        case.wait_dns(started)
        report["phase"] = name + "_exit_wait"
        if stop_signal is not None:
            require(child.poll() is None, "cli_exited_before_signal")
            signal_started = time.monotonic()
            child.send_signal(stop_signal)
            end = signal_started + SIGNAL_SECONDS
            if name == "before_sigterm":
                while time.monotonic() < end:
                    require(child.poll() is None, "before_blocking_not_reproduced")
                    case.pump(end - time.monotonic())
                require(child.poll() is None, "before_blocking_not_reproduced")
                record["signal_wait_ms"] = round((time.monotonic() - signal_started) * 1000)
                # Cancellation must have completed at API level while shutdown
                # remains blocked. Do not accept an unhandled/lost signal.
                case.check_output("api_request_cancelled")
                record["result"] = "blocking_reproduced"
            else:
                code = case.wait_exit(end)
                record["signal_wait_ms"] = round((time.monotonic() - signal_started) * 1000)
                require(time.monotonic() <= end and code == 1, "cli_cancel_exit_invalid")
                case.check_output("api_request_cancelled")
                record.update(result="passed", exit_code=code, reason="api_request_cancelled")
        else:
            end = started + TIMEOUT_SECONDS
            code = case.wait_exit(end)
            require(time.monotonic() <= end and code == 1, "cli_timeout_exit_invalid")
            case.check_output("api_request_timeout")
            record.update(result="passed", exit_code=code, reason="api_request_timeout")
    except BaseException:
        record["result"] = "failed"
        raise
    finally:
        record["elapsed_ms"] = round((time.monotonic() - started) * 1000)
        if case is not None:
            case.close()
        else:
            # Also cover a failure while preparing selector/pipe ownership.
            if child.poll() is None:
                child.kill()
            try:
                child.wait(timeout=max(0.001, min(CLEANUP_SECONDS, budget.end - time.monotonic())))
            finally:
                child.stdout.close()
                child.stderr.close()
        record["cleanup"] = "owned_child_reaped"


def interrupted(signum, frame):
    raise FixtureFailure("fixture_interrupted")


def main():
    budget = Budget()
    report = {"result": "failed", "phase": "preflight", "cases": []}
    dns_socket = None
    try:
        parser = Arguments(add_help=False, allow_abbrev=False)
        parser.add_argument("--rootfs", required=True)
        parser.add_argument("--before-binary", required=True)
        parser.add_argument("--after-binary", required=True)
        args = parser.parse_args()
        signal.signal(signal.SIGTERM, interrupted)
        signal.signal(signal.SIGINT, interrupted)
        root, chroot = preflight(args, budget)
        report["isolation"] = {"marker": True, "loopback_only": True, "main_routes": 0}
        dns_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        dns_socket.bind(("127.0.0.1", 53))
        dns_socket.setblocking(False)
        for name, binary, stop_signal in (
            ("before_sigterm", args.before_binary, signal.SIGTERM),
            ("after_sigterm", args.after_binary, signal.SIGTERM),
            ("after_sigint", args.after_binary, signal.SIGINT),
            ("after_timeout", args.after_binary, None),
        ):
            run_case(name, binary, stop_signal, root, chroot, dns_socket, budget, report)
        report.update(result="passed", phase="complete")
    except FixtureFailure as error:
        report["reason"] = str(error)
    except subprocess.TimeoutExpired:
        report["reason"] = "subprocess_deadline_exceeded"
    except (OSError, ValueError, TypeError):
        report["reason"] = "fixture_environment_invalid"
    except BaseException:
        # Never echo exception arguments, raw CLI output, packets or paths.
        report["reason"] = "fixture_internal_error"
    finally:
        if dns_socket is not None:
            dns_socket.close()
    report["elapsed_ms"] = budget.elapsed_ms()
    print(json.dumps(report, ensure_ascii=True, sort_keys=True))
    return 0 if report["result"] == "passed" else 1


if __name__ == "__main__":
    sys.exit(main())
