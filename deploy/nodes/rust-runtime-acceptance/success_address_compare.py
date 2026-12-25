#!/usr/bin/env python3
"""Real Mihomo ABBA proof of short-lived successful-address ordering on loopback."""
import hashlib
import json
import math
import os
from pathlib import Path
import secrets
import signal
import socket
import time

from dns_check import (DnsServer, SafeParser, cleanup_fixture, dns_text, domain_echo,
                       executable, launch_runtime, prepare_output, rewrite_private)
from dns_compare import BacklogBlocker, SynCapture
from run import Failure, Fixture, json_bytes, private_write, require


SAMPLES = 12
WINDOW_SECONDS = 30
ROUND_ORDER = ("baseline", "updated", "updated", "baseline")
PHASES = ("blocked_first", "healthy_control")


def failure_fields(error):
    result = {"failure_type": type(error).__name__}
    if isinstance(error, Failure):
        result["failure_code"] = str(error)
    return result


def distribution(samples):
    """Failed samples remain in the result, but are never successful timings."""
    values = sorted(sample["echo_ms"] for sample in samples if sample["status"] == "passed")
    return {"attempted": len(samples), "passed": len(values),
            "failed": len(samples) - len(values), "samples_ms": values,
            "p50_ms": values[math.ceil(len(values) * 0.50) - 1] if values else None,
            "p95_ms": values[math.ceil(len(values) * 0.95) - 1] if values else None}


def measurement_failures(evidence, label):
    """Require the observed SYN change as well as complete, successful echoes."""
    failures = []
    for name in PHASES:
        phase = evidence["phases"].get(name)
        if phase is None:
            failures.append(name + "_missing")
            continue
        samples = phase["samples"]
        if len(samples) != SAMPLES:
            failures.append(name + "_sample_count")
        if not 0 < phase["wall_seconds"] < WINDOW_SECONDS:
            failures.append(name + "_outside_fixed_window")
        if any(sample["status"] != "passed" or not sample["evidence_valid"] for sample in samples):
            failures.append(name + "_sample_failed")
        if not samples:
            continue
        counts = [sample["new_blocked_syn_flows"] for sample in samples]
        if name == "healthy_control":
            if any(value != 0 for value in counts):
                failures.append("healthy_control_blocked_syn")
        else:
            if counts[0] is None or counts[0] < 1:
                failures.append("first_request_fault_not_observed")
            if label == "baseline" and any(value is None or value < 1 for value in counts[1:]):
                failures.append("baseline_repeated_fault_not_observed")
            if label == "updated" and any(value != 0 for value in counts[1:]):
                failures.append("updated_repeated_blocked_syn")
    return failures


def processes_exited_cleanly(result):
    expected = result["address_memory"].get("started_process_names", [])
    processes = result.get("processes", [])
    return (len(expected) == len(set(expected)) == 2 and len(processes) == 2
            and {process["name"] for process in processes} == set(expected)
            and all(type(process["exit_code"]) is int and process["exit_code"] == 0
                    for process in processes))


def comparison_result(rounds, interrupted=False):
    """Fail closed on missing rounds, failed samples, cleanup, or absent benefit."""
    checks = []

    def check(name, condition):
        checks.append({"name": name, "status": "passed" if condition else "failed"})

    check("complete_abba_order", [item["label"] for item in rounds] == list(ROUND_ORDER))
    check("not_interrupted", not interrupted)
    payloads = []
    grouped = {label: {name: {"first": [], "following": []} for name in PHASES}
               for label in ("baseline", "updated")}
    for index, item in enumerate(rounds):
        result = item["result"]
        evidence = result["address_memory"]
        check("round_" + str(index + 1) + "_successful_and_clean",
              result["status"] == "passed" and result.get("cleanup_completed") is True)
        check("round_" + str(index + 1) + "_runtime_and_mihomo_exit_zero",
              processes_exited_cleanly(result))
        failures = measurement_failures(evidence, item["label"])
        check("round_" + str(index + 1) + "_measurement_evidence", not failures)
        for name in PHASES:
            samples = evidence["phases"].get(name, {}).get("samples", [])
            grouped[item["label"]][name]["first"].extend(samples[:1])
            grouped[item["label"]][name]["following"].extend(samples[1:])
            payloads.extend(sample["payload_sha256"] for sample in samples)
    check("all_request_payloads_unique", bool(payloads) and len(payloads) == len(set(payloads)))
    metrics = {label: {name: {part: distribution(samples) for part, samples in parts.items()}
                       for name, parts in phases.items()} for label, phases in grouped.items()}
    baseline = metrics["baseline"]["blocked_first"]["following"]
    updated = metrics["updated"]["blocked_first"]["following"]
    check("complete_following_samples", baseline["passed"] == updated["passed"] == 2 * (SAMPLES - 1)
          and baseline["failed"] == updated["failed"] == 0)
    check("following_p50_reduced", baseline["p50_ms"] is not None and updated["p50_ms"] is not None
          and updated["p50_ms"] < baseline["p50_ms"])
    return {"status": "passed" if all(check["status"] == "passed" for check in checks) else "failed",
            "scope": "isolated_loopback_actual_mihomo_success_address_ordering",
            "checks": checks, "metrics": metrics, "rounds": rounds,
            "healthy_control_speedup_claimed": False,
            "packet_data_persisted": False, "interrupted": interrupted}


def measure_sample(fixture, phase, domain, index, port, seen, payloads):
    payload = b"success-address-echo-" + secrets.token_bytes(48)
    digest = hashlib.sha256(payload).hexdigest()
    require(digest not in payloads, "request_payload_not_unique")
    payloads.add(digest)
    sample = {"index": index, "role": "first" if index == 0 else "following",
              "status": "failed", "evidence_valid": False, "echo_equal": False,
              "echo_ms": None, "payload_sha256": digest, "payload_bytes": len(payload),
              "new_blocked_syn_flows": None, "capture_kernel_drops": None,
              "socket_timeout_seconds": 12, "errors": []}
    phase["samples"].append(sample)
    capture, pending = None, None
    marker = fixture.mark()
    started = time.perf_counter()
    try:
        capture = SynCapture(port)
        started = time.perf_counter()
        sample["echo_ms"] = domain_echo(fixture, "success-address", domain, payload, timeout=12)
        sample["echo_equal"] = True
    except BaseException as error:
        sample.update(failure_fields(error), elapsed_ms=(time.perf_counter() - started) * 1000,
                      client_socket_timed_out=isinstance(error, socket.timeout))
        sample["errors"].append("echo_or_capture_failed")
        if isinstance(error, (InterruptedError, KeyboardInterrupt, SystemExit)):
            pending = error
    finally:
        # A second signal cannot abandon the exact capture thread/socket.
        old_term = signal.signal(signal.SIGTERM, signal.SIG_IGN)
        old_int = signal.signal(signal.SIGINT, signal.SIG_IGN)
        try:
            if capture is not None:
                try:
                    if not capture.close():
                        sample["errors"].append("syn_capture_invalid")
                    # close() drains until 100 ms without packets, joins the
                    # thread, and reads kernel drop statistics before returning.
                    current = set(capture.seen)
                    sample["observed_blocked_syn_flows"] = len(current)
                    sample["new_blocked_syn_flows"] = len(current - seen)
                    sample["previously_seen_blocked_syn_flows"] = len(current & seen)
                    sample["capture_kernel_drops"] = capture.kernel_drops
                    seen.update(current)
                except Exception as error:
                    sample["errors"].append("syn_capture_cleanup_failed")
                    sample["capture_failure_type"] = type(error).__name__
            else:
                sample["errors"].append("syn_capture_missing")
            uid = fixture.client_info["success-address"]["uid"]
            accepts = fixture.event_list("target_accept", marker)
            received = fixture.event_list("target_received", marker)
            queries = fixture.event_list("dns_query", marker)
            sample["healthy_target_accepts"] = sum(event["user_id"] == uid for event in accepts)
            sample["healthy_target_received_bytes"] = sum(event["bytes"] for event in received
                                                          if event["user_id"] == uid
                                                          and event["transport"] == "tcp")
            sample["a_queries"] = sum(event["qtype"] == 1 for event in queries)
            sample["aaaa_queries"] = sum(event["qtype"] == 28 for event in queries)
            if sample["healthy_target_accepts"] != 1 or len(accepts) != 1:
                sample["errors"].append("healthy_target_accept_count")
            if sample["healthy_target_received_bytes"] != len(payload):
                sample["errors"].append("healthy_target_byte_count")
            if (sample["a_queries"] < 1 or not all(event["recognized"] and event["response_sent"]
                    and event["resolver"] == "controlled" and event["test"] == phase["name"]
                    for event in queries)):
                sample["errors"].append("controlled_dns_query_evidence")
            if sample["capture_kernel_drops"] != 0:
                sample["errors"].append("syn_capture_drop_statistics")
            sample["evidence_valid"] = not sample["errors"]
            if sample["echo_equal"] and sample["evidence_valid"]:
                sample["status"] = "passed"
            fixture.save()
        finally:
            signal.signal(signal.SIGTERM, old_term)
            signal.signal(signal.SIGINT, old_int)
    if pending is not None:
        raise pending
    return sample


def run_phase(fixture, evidence, name, domain, port, seen, payloads):
    phase = {"name": name, "planned_samples": SAMPLES, "samples": [], "wall_seconds": 0}
    evidence["phases"][name] = phase
    started = time.monotonic()
    try:
        for index in range(SAMPLES):
            fixture.phase = name + "_sample_" + str(index)
            sample = measure_sample(fixture, phase, domain, index, port, seen, payloads)
            if sample["status"] != "passed":
                # Preserve the failing request and exact unattempted count;
                # do not turn repeated timeouts into a timing distribution.
                break
    finally:
        phase["wall_seconds"] = time.monotonic() - started
        phase["not_attempted"] = SAMPLES - len(phase["samples"])
        phase["first"] = distribution(phase["samples"][:1])
        phase["following"] = distribution(phase["samples"][1:])
        fixture.save()


def compare_round(binary, client, output, label):
    output.mkdir(mode=0o700)
    fixture = Fixture(binary, client, output)
    servers, blocker = [], None
    evidence = {"label": label, "samples_per_phase": SAMPLES,
                "fixed_window_seconds": WINDOW_SECONDS, "phases": {},
                "runtime_restarts": 0, "client_restarts": 0}
    fixture.result["address_memory"] = evidence
    try:
        fixture.setup()
        fixture.phase = "success_address_configuration"
        config = json.loads(fixture.config.read_bytes())
        config.update(DNS1="127.0.0.2", DNS2="127.0.0.2")
        rewrite_private(fixture.config, json_bytes(config))
        # Both inputs support the sidecar. Effective configuration is identical.
        private_write(fixture.config.with_name("DNS.toml"), dns_text("127.0.0.2"))
        names = {"blocked-first.fixture.test": ("blocked_first", ("127.0.0.2", "127.0.0.1")),
                 "healthy-control.fixture.test": ("healthy_control", ("127.0.0.1", "127.0.0.2"))}
        servers.append(DnsServer(fixture, "controlled", "127.0.0.2", names))
        port = fixture.targets[fixture.rows[0]["id"]]["tcp"]
        # These direct probes happen before any official SYN capture.
        blocker = BacklogBlocker(port)
        evidence["backlog_probe_before_ms"] = blocker.probe_ms
        fixture.check("backlog_fault_proven_before_runtime_requests", probe_ms=blocker.probe_ms)
        for reservation in fixture.reservations:
            for stream in reservation:
                stream.close()
        runtime_pid = launch_runtime(fixture, "runtime")
        client_process = fixture.start_client("success-address", fixture.rows[0])["process"]
        client_pid = client_process.pid
        evidence["started_process_names"] = [name for name, process in fixture.processes
                                             if process is fixture.runtime or process is client_process]
        seen, payloads = set(), set()
        for domain, (name, _) in names.items():
            run_phase(fixture, evidence, name, domain, port, seen, payloads)
        # All per-request captures have been closed before this final probe.
        blocker.prove_blocked(port)
        evidence["backlog_probe_after_ms"] = blocker.probe_ms
        fixture.check("backlog_fault_still_present_after_all_requests", probe_ms=blocker.probe_ms)
        fixture.check("same_runtime_and_client_remain_healthy",
                      fixture.runtime.pid == runtime_pid and fixture.runtime.poll() is None
                      and fixture.client_info["success-address"]["process"].pid == client_pid
                      and fixture.client_info["success-address"]["process"].poll() is None
                      and bool(fixture.ready()))
        evidence["measurement_failures"] = measurement_failures(evidence, label)
        fixture.check("complete_address_ordering_evidence", not evidence["measurement_failures"])
        fixture.result["status"] = "passed"
    except BaseException as error:
        fixture.result.update(status="failed", failed_stage=fixture.phase, **failure_fields(error))
    finally:
        old_term = signal.signal(signal.SIGTERM, signal.SIG_IGN)
        old_int = signal.signal(signal.SIGINT, signal.SIG_IGN)
        try:
            cleanup_fixture(fixture, servers)
            try:
                fixture.check("runtime_and_mihomo_exit_zero", processes_exited_cleanly(fixture.result))
            except Exception:
                fixture.result["status"] = "failed"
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
        raise InterruptedError("success_address_comparison_termination")

    signal.signal(signal.SIGTERM, terminate)
    signal.signal(signal.SIGINT, terminate)
    try:
        parser = SafeParser(allow_abbrev=False, add_help=False)
        for name in ("baseline", "updated", "client", "output"):
            parser.add_argument("--" + name, type=Path, required=True)
        args = parser.parse_args()
        binaries = {"baseline": executable(args.baseline), "updated": executable(args.updated)}
        client = executable(args.client)
        output = prepare_output(args.output)
        for index, label in enumerate(ROUND_ORDER):
            result = compare_round(binaries[label], client, output / (str(index + 1) + "-" + label), label)
            rounds.append({"label": label, "result": result})
            private_write(output / ("comparison-" + str(index + 1) + ".json"),
                          json_bytes(comparison_result(rounds, interrupted)))
            if interrupted:
                break
        summary = comparison_result(rounds, interrupted)
    except BaseException as error:
        summary = {"status": "failed", "rounds": rounds, "interrupted": interrupted,
                   **failure_fields(error)}
    if output is not None:
        try:
            private_write(output / "comparison.json", json_bytes(summary))
        except Exception:
            summary["status"] = "failed"
    print("success_address_comparison_status=" + summary["status"])
    return 0 if summary["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
