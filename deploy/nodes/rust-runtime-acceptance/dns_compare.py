#!/usr/bin/env python3
"""Controlled DNS/connect-delay comparison; no external network or packet persistence."""
import json
import os
from pathlib import Path
import signal
import socket
import struct
import threading
import time

from dns_check import (DnsServer, SafeParser, cleanup_fixture, dns_text, domain_echo,
                       executable, launch_runtime, prepare_output, rewrite_private)
from run import Failure, Fixture, json_bytes, private_write, require


class BacklogBlocker:
    """Linux listen(0) retains one completed connection; never accept it."""
    def __init__(self, port):
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.filler = None
        try:
            self.listener.bind(("127.0.0.2", port))
            self.listener.listen(0)
            self.filler = socket.create_connection(("127.0.0.2", port), timeout=1)
            self.prove_blocked(port)
        except BaseException:
            self.close()
            raise

    def prove_blocked(self, port):
        started = time.perf_counter()
        timed_out = False
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.settimeout(0.25)
            try:
                probe.connect(("127.0.0.2", port))
            except socket.timeout:
                timed_out = True
        self.probe_ms = (time.perf_counter() - started) * 1000
        require(timed_out and self.probe_ms >= 240, "backlog_fault_not_observed")

    def close(self):
        if self.filler is not None:
            self.filler.close()
        self.listener.close()


class SynCapture:
    """Only retain deduplicated TCP SYN header counts to the blocked target."""
    def __init__(self, port):
        self.port = port
        self.cancel = threading.Event()
        self.seen = set()
        self.errors = []
        self.kernel_drops = None
        self.thread = None
        # These exact Linux packet constants/layouts are also used by diagnose.py.
        self.stream = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0003))
        try:
            self.stream.bind(("lo", 0x0003))
            self.stream.settimeout(0.1)
            self.thread = threading.Thread(target=self.loop, daemon=True)
            self.thread.start()
        except BaseException:
            self.stream.close()
            raise

    def loop(self):
        packets = 0
        try:
            while True:
                try:
                    data, address = self.stream.recvfrom(160)
                except socket.timeout:
                    if self.cancel.is_set():
                        return
                    continue
                packets += 1
                require(packets <= 100000, "syn_capture_packet_limit")
                if (len(address) != 5 or address[0] != "lo" or address[1] != 0x0800
                        or address[3] != 0x0304 or len(data) < 40 or data[0] >> 4 != 4):
                    continue
                if data[9] != socket.IPPROTO_TCP or data[16:20] != b"\x7f\x00\x00\x02":
                    continue
                ihl = (data[0] & 15) * 4
                total, fragments = struct.unpack_from("!H2xH", data, 2)
                require(20 <= ihl <= 60 and ihl + 20 <= len(data) and total >= ihl + 20
                        and fragments & 0x3fff == 0, "syn_capture_header_invalid")
                source, destination, sequence = struct.unpack_from("!HHI", data, ihl)
                if destination != self.port:
                    continue
                tcp_length = (data[ihl + 12] >> 4) * 4
                require(20 <= tcp_length <= 60 and ihl + tcp_length <= min(total, len(data)),
                        "syn_capture_tcp_header_invalid")
                flags = data[ihl + 13]
                if flags & 2 and not flags & 16:
                    self.seen.add((bytes(data[12:16]), source, sequence))
                    require(len(self.seen) <= 64, "syn_capture_flow_limit")
        except Exception:
            self.errors.append("syn_capture_failed")
        finally:
            try:
                _, self.kernel_drops = struct.unpack("=II", self.stream.getsockopt(0x0107, 6, 8))
                if self.kernel_drops:
                    self.errors.append("syn_capture_kernel_drop")
            except Exception:
                self.errors.append("syn_capture_statistics_failed")

    def close(self):
        self.cancel.set()
        if self.thread:
            self.thread.join(timeout=3)
            if self.thread.is_alive():
                self.stream.close()
                self.thread.join(timeout=1)
                self.errors.append("syn_capture_thread_timeout")
        self.stream.close()
        return not self.errors


def ipv6_capability():
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as stream:
            stream.bind(("::", 0))
            stream.connect(("::1", 0))
        return True
    except OSError:
        return False


def compare_round(binary, client, output, label, scenario):
    output.mkdir(mode=0o700)
    fixture = Fixture(binary, client, output)
    servers, blocker, capture = [], None, None
    evidence = {"label": label, "scenario": scenario, "socket_timeout_seconds": 12,
                "scope": "controlled_loopback_fault_injection", "fixture_valid": False}
    try:
        fixture.setup()
        fixture.phase = "comparison_configuration"
        config = json.loads(fixture.config.read_bytes())
        config.update(DNS1="127.0.0.2", DNS2="127.0.0.2")
        rewrite_private(fixture.config, json_bytes(config))
        if label == "updated":
            private_write(fixture.config.with_name("DNS.toml"), dns_text("127.0.0.2"))
        # Only the updated binary reads a sidecar; effective DNS is identical.
        domain = scenario.replace("_", "-") + "-" + label + ".fixture.test"
        addresses = ("127.0.0.2", "127.0.0.1") if scenario == "blocked_first_address" else ("127.0.0.1",)
        servers.append(DnsServer(fixture, "controlled", "127.0.0.2",
                                 {domain: (scenario, addresses)},
                                 drop_aaaa=scenario == "silent_aaaa"))
        if scenario == "blocked_first_address":
            blocker = BacklogBlocker(fixture.targets[fixture.rows[0]["id"]]["tcp"])
            fixture.check("backlog_fault_proven_before_runtime_request", probe_ms=blocker.probe_ms)
            evidence["backlog_probe_ms"] = blocker.probe_ms
        else:
            evidence["ipv6_capability"] = ipv6_capability()
            require(evidence["ipv6_capability"], "silent_aaaa_requires_ipv6_capability")
        for reservation in fixture.reservations:
            for stream in reservation:
                stream.close()
        launch_runtime(fixture, "runtime")
        fixture.start_client("dns", fixture.rows[0])
        if blocker is not None:
            # Start after direct fault probes, so they cannot supply the SYN proof.
            capture = SynCapture(fixture.targets[fixture.rows[0]["id"]]["tcp"])
        fixture.phase = "comparison_actual_echo"
        marker = fixture.mark()
        started = time.perf_counter()
        try:
            elapsed = domain_echo(fixture, "dns", domain, b"dns-connect-comparison-echo", timeout=12)
            evidence.update(echo_status="passed", first_echo_ms=elapsed)
        except Exception as error:
            evidence.update(echo_status="failed", elapsed_ms=(time.perf_counter() - started) * 1000,
                            error_type=type(error).__name__)
            if isinstance(error, Failure):
                evidence["failure_code"] = str(error)
            # A socket timeout is a 12-second client result, never inferred as
            # the runtime's 10-second target-connect deadline.
            evidence["client_socket_timed_out"] = isinstance(error, socket.timeout)
        if capture is not None:
            require(capture.close(), "blocked_target_syn_capture_invalid")
            evidence["blocked_target_syn_flows"] = len(capture.seen)
            evidence["capture_kernel_drops"] = capture.kernel_drops
            require(bool(capture.seen), "runtime_blocked_target_syn_not_observed")
            capture = None
        queries = fixture.event_list("dns_query", marker)
        evidence["a_queries"] = sum(event["qtype"] == 1 for event in queries)
        evidence["aaaa_queries"] = sum(event["qtype"] == 28 for event in queries)
        evidence["aaaa_responses"] = sum(event["qtype"] == 28 and event["response_sent"] for event in queries)
        evidence["healthy_target_accepts"] = len(fixture.event_list("target_accept", marker))
        if scenario == "blocked_first_address" or label == "updated":
            require(evidence["a_queries"] > 0, "comparison_a_query_not_observed")
        if scenario == "silent_aaaa":
            require(evidence["aaaa_responses"] == 0, "silent_aaaa_response_unexpected")
            if label == "baseline":
                require(evidence["aaaa_queries"] > 0, "silent_aaaa_fault_not_observed")
        fixture.check("comparison_runtime_still_healthy", bool(fixture.ready()))
        evidence["fixture_valid"] = True
        fixture.result["status"] = "passed"
        if label == "updated" and evidence["echo_status"] != "passed":
            fixture.result["status"] = "failed"
    except BaseException as error:
        fixture.result.update(status="failed", failed_stage=fixture.phase,
                              failure_type=type(error).__name__)
        if isinstance(error, Failure):
            fixture.result["failure_code"] = str(error)
    finally:
        old_term = signal.signal(signal.SIGTERM, signal.SIG_IGN)
        old_int = signal.signal(signal.SIGINT, signal.SIG_IGN)
        try:
            fixture.result["comparison"] = evidence
            try:
                if capture is not None and not capture.close():
                    fixture.result["status"] = "failed"
            except Exception:
                fixture.result["status"] = "failed"
            cleanup_fixture(fixture, servers)
            try:
                if blocker is not None:
                    blocker.close()
            except Exception:
                fixture.result.update(status="failed", cleanup_completed=False)
                fixture.result["dns_cleanup_errors"].append("backlog_cleanup_failed")
            try:
                fixture.save()
            except Exception:
                fixture.result.update(status="failed", cleanup_completed=False)
                fixture.result["dns_cleanup_errors"].append("comparison_save_failed")
        finally:
            signal.signal(signal.SIGTERM, old_term)
            signal.signal(signal.SIGINT, old_int)
    return fixture.result


def main():
    os.umask(0o077)
    rounds, output, interrupted = [], None, False

    def terminate(signum, frame):
        nonlocal interrupted
        interrupted = True
        raise InterruptedError("dns_comparison_termination")

    signal.signal(signal.SIGTERM, terminate)
    signal.signal(signal.SIGINT, terminate)
    try:
        parser = SafeParser(allow_abbrev=False, add_help=False)
        for name in ("binary", "client", "output"):
            parser.add_argument("--" + name, type=Path, required=True)
        parser.add_argument("--baseline", type=Path)
        args = parser.parse_args()
        binaries = {"updated": executable(args.binary)}
        if args.baseline is not None:
            binaries["baseline"] = executable(args.baseline)
        client = executable(args.client)
        output = prepare_output(args.output)
        for scenario in ("blocked_first_address", "silent_aaaa"):
            for label in (("baseline", "updated") if "baseline" in binaries else ("updated",)):
                result = compare_round(binaries[label], client, output / (scenario + "-" + label), label, scenario)
                rounds.append(result)
                require(not interrupted, "comparison_interrupted")
    except BaseException:
        interrupted = True
    finally:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        failed = interrupted or not rounds or any(result["status"] != "passed" for result in rounds)
        if output is not None:
            try:
                private_write(output / "comparison.json", json.dumps({
                    "status": "failed" if failed else "completed", "rounds": rounds,
                    "limitations": ["controlled_loopback_faults_not_public_network_root_cause",
                                    "client_echo_time_not_inferred_runtime_connect_time",
                                    "one_sample_per_scenario_and_binary_not_statistical_benchmark"]}, indent=2))
            except Exception:
                failed = True
    print("FAILED dns_connection_comparison" if failed else "COMPLETED dns_connection_comparison")
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
