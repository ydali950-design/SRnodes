#!/usr/bin/env python3
"""Fixed TCP-only ABBA loads through actual Mihomo in a loopback namespace.

Each profile/rate/chunk combination owns a fresh Fixture. Application write
sizes do not prescribe TCP segmentation or the runtime's read boundaries.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import socket
import stat
import threading
import time

from resource_profile import ProcessReader, measured
from run import Fixture, USER_AGENT, private_write, require, socks_open


PROFILES = ("chacha", "aes256", "host", "protocol")
NODE_SPEEDLIMITS = (0, 8192, 64)
CHUNK_BYTES = (1024, 32768)
TOTAL_BYTES = 32 * 1024 * 1024
TRANSFER_TIMEOUT_SECONDS = 30
ABBA = ("baseline", "updated", "updated", "baseline")
SCENARIOS = tuple(f"{rate}:{chunk}" for rate in NODE_SPEEDLIMITS for chunk in CHUNK_BYTES)


def workloads(profile=None, scenario=None):
    require(profile is None or profile in PROFILES, "tcp_overhead_profile_selection")
    require(scenario is None or scenario in SCENARIOS, "tcp_overhead_scenario_selection")
    return [{"profile": name, "node_speedlimit": rate, "chunk_bytes": chunk,
             "bytes_each_direction": TOTAL_BYTES}
            for name in PROFILES for rate in NODE_SPEEDLIMITS for chunk in CHUNK_BYTES
            if (profile is None or name == profile)
            and (scenario is None or f"{rate}:{chunk}" == scenario)]


def transfer(fixture, name, chunk_bytes, result, size=TOTAL_BYTES,
             half_close_after_send=False):
    require(type(size) is int and size > 0 and type(chunk_bytes) is int and chunk_bytes > 0,
            "tcp_overhead_payload_shape")
    result.update(requested_bytes_each_direction=size, application_chunk_bytes=chunk_bytes,
                  completed_sendall_bytes=0, received_bytes=0, verified_received_bytes=0,
                  sendall_calls=0, sender_errors=[], half_close_after_send=half_close_after_send)
    # Fixed, non-repeating test data also detects misplaced/repeated chunks.
    payload = hashlib.shake_256(b"SRnodes fixed TCP overhead payload v1").digest(size)
    view = memoryview(payload)
    info = fixture.client_info[name]
    marker = fixture.mark()
    stream, _ = socks_open(info["port"], 1, fixture.targets[info["uid"]]["tcp"])
    stream.settimeout(TRANSFER_TIMEOUT_SECONDS)
    sender = None
    try:
        fixture.wait(lambda: any(event["user_id"] == info["uid"]
                                for event in fixture.event_list("target_accept", marker)),
                     "tcp_overhead_target_ready", seconds=5)

        def send():
            try:
                for offset in range(0, size, chunk_bytes):
                    part = view[offset:min(offset + chunk_bytes, size)]
                    stream.sendall(part)
                    result["completed_sendall_bytes"] += len(part)
                    result["sendall_calls"] += 1
                if half_close_after_send:
                    stream.shutdown(socket.SHUT_WR)
            except Exception as error:
                # A failed sendall may have written a partial prefix. Only
                # completed calls count here; never infer an unsent remainder.
                result["sender_errors"].append(type(error).__name__)

        started = time.perf_counter()
        sender = threading.Thread(target=send, name="srnodes-tcp-overhead-sender", daemon=True)
        sender.start()
        while result["received_bytes"] < size:
            offset = result["received_bytes"]
            data = stream.recv(min(65536, size - offset))
            require(bool(data), "tcp_overhead_early_eof")
            result["received_bytes"] += len(data)
            require(data == view[offset:offset + len(data)], "tcp_overhead_content")
            result["verified_received_bytes"] += len(data)
        elapsed = time.perf_counter() - started
        sender.join(timeout=TRANSFER_TIMEOUT_SECONDS + 1)
        require(not sender.is_alive() and not result["sender_errors"], "tcp_overhead_sender")
        require(result["completed_sendall_bytes"] == size, "tcp_overhead_sent_bytes")
        if half_close_after_send:
            require(stream.recv(1) == b"", "tcp_overhead_half_close_eof")
            result["eof_after_half_close"] = True
        result.update(elapsed_seconds=elapsed, completed_bidirectional_payload_bytes=2 * size,
                      echo_payload_mib_per_second=size / (1024 * 1024) / elapsed)
    finally:
        try:
            stream.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        stream.close()
        if sender is not None and sender.ident is not None:
            sender.join(timeout=TRANSFER_TIMEOUT_SECONDS + 1)
            require(not sender.is_alive(), "tcp_overhead_sender_cleanup")


def normalize_cpu(measurement):
    measurement["cpu_seconds_per_completed_bidirectional_gib"] = None
    if measurement["status"] != "passed":
        return
    cpu = measurement["resources"]["cpu_seconds"]
    completed = measurement["transfer"]["completed_bidirectional_payload_bytes"]
    if cpu is not None and completed > 0:
        measurement["cpu_seconds_per_completed_bidirectional_gib"] = cpu / (completed / 1024 ** 3)


def run_scenario(binary, client, output, workload, half_close_after_send=False):
    output.mkdir(mode=0o700)
    fixture = Fixture(binary, client, output)
    observation = fixture.result["tcp_overhead"] = {
        "workload": workload,
        "configured_rate_bytes_per_second": workload["node_speedlimit"] * 128 * 1024,
        "cpu_scope": "runtime_process_only_including_background_work",
        "application_chunk_is_not_tcp_read_size": True,
        "half_close_after_send": half_close_after_send,
    }
    interrupted = False
    try:
        fixture.setup()
        node = dict(fixture.state["node"])
        node["node_speedlimit"] = workload["node_speedlimit"]
        fixture.update(node=node)
        for reservation in fixture.reservations:
            for item in reservation:
                item.close()
        fixture.runtime = fixture.spawn("runtime", [str(binary), "run", "--config",
                                        str(fixture.config)], env=fixture.env)
        fixture.wait(lambda: fixture.ready(), "tcp_overhead_runtime_ready", seconds=18)
        name = workload["profile"]
        if name == "chacha":
            fixture.start_client(name, fixture.rows[0], require_running=True)
        elif name == "aes256":
            fixture.start_client(name, fixture.rows[1], require_running=True)
        elif name == "host":
            fixture.start_client(name, fixture.rows[0], fixture.rows[2], require_running=True)
        elif name == "protocol":
            fixture.start_client(name, fixture.rows[1], fixture.rows[3], require_running=True)
        else:
            require(False, "tcp_overhead_profile")
        # One fixed warmup; reconnect for the measured stream. At 64 the
        # limiter debt from these seven bytes is negligible but not reset.
        fixture.tcp(name, b"warmup!", wait_for_target=True)
        measurement = observation["measurement"] = {}
        reader = ProcessReader(fixture.runtime)

        def load(part):
            part["transfer"] = {}
            transfer(fixture, name, workload["chunk_bytes"], part["transfer"],
                     size=workload["bytes_each_direction"],
                     half_close_after_send=half_close_after_send)

        measured(reader, measurement, load)
        normalize_cpu(measurement)
        observation["runtime_starttime_ticks"] = reader.starttime
        fixture.check("tcp_overhead_transfer_and_resource_samples", measurement["status"] == "passed")
        fixture.check("tcp_overhead_health_after_load", bool(fixture.ready()))
        fixture.result["status"] = "passed"
    except BaseException as error:
        fixture.result["status"] = "failed"
        fixture.result["failure_type"] = type(error).__name__
        interrupted = isinstance(error, (InterruptedError, KeyboardInterrupt, SystemExit))
    finally:
        previous = {item: signal.signal(item, signal.SIG_IGN)
                    for item in (signal.SIGTERM, signal.SIGINT)}
        try:
            try:
                fixture.result["owned_processes_alive_before_cleanup"] = (
                    bool(fixture.processes) and all(process.poll() is None for _, process in fixture.processes))
            except Exception:
                fixture.result["owned_processes_alive_before_cleanup"] = False
            try:
                cleaned = fixture.cleanup()
            except BaseException as error:
                cleaned = False
                fixture.result["cleanup_failure_type"] = type(error).__name__
            if not cleaned:
                fixture.result["status"] = "failed"
            try:
                logs = b"\n".join(path.read_bytes() for path in output.glob("*.log"))
                fixture.check("tcp_overhead_logs_redact_synthetic_secrets",
                              all(secret.encode() not in logs for secret in fixture.sensitive))
                requests = fixture.event_list("request")
                fixture.check("tcp_overhead_api_contract_and_branded_agent",
                              bool(requests) and all(item["contract"] and item["user_agent"] == USER_AGENT
                                                     for item in requests))
                fixture.check("tcp_overhead_owned_processes_exited_cleanly",
                              fixture.result["owned_processes_alive_before_cleanup"]
                              and bool(fixture.result["processes"])
                              and all(item["exit_code"] == 0 for item in fixture.result["processes"]))
            except Exception:
                fixture.result["status"] = "failed"
                fixture.result["final_contract_or_redaction_failed"] = True
            fixture.result["finished"] = time.time()
            fixture.save()
        finally:
            for item, handler in previous.items():
                signal.signal(item, handler)
    if interrupted:
        raise InterruptedError("tcp_overhead_interrupted_after_cleanup")
    return fixture.result


def save_json(path, value):
    # private_write intentionally uses O_EXCL. Follow Fixture.save's atomic
    # replace pattern instead of attempting to overwrite an existing file.
    temporary = path.with_suffix(".new")
    private_write(temporary, json.dumps(value, indent=2))
    os.replace(temporary, path)


def run_comparison(paths, output, half_close_after_send=False, profile=None, scenario=None):
    summary = {"scope": "isolated_loopback_actual_mihomo_TCP_ABBA",
               "order": list(ABBA), "workloads": workloads(profile, scenario),
               "selection": {"profile": profile, "scenario": scenario,
                             "full_matrix": profile is None and scenario is None},
               "rounds": [], "artifact_sha256": {},
               "half_close_after_send": half_close_after_send,
               "limitations": ["includes_client_and_echo_fixture_overhead",
                               "cpu_includes_runtime_background_work_and_connection_setup",
                               "application_writes_do_not_fix_tcp_read_boundaries",
                               "rss_pss_are_sampled_not_allocation_counts",
                               "nonzero_config_does_not_measure_rate_wait_duration",
                               "not_internet_bandwidth", "not_maximum_runtime_throughput",
                               "no_per_change_attribution_without_separate_builds"]}
    for index, label in enumerate(ABBA):
        round_output = output / f"{index}-{label}"
        round_output.mkdir(mode=0o700)
        round_result = {"label": label, "scenarios": [], "status": "running"}
        summary["rounds"].append(round_result)
        for number, workload in enumerate(summary["workloads"]):
            result = run_scenario(paths[label], paths["client"], round_output / str(number),
                                  workload, half_close_after_send=half_close_after_send)
            expected = summary["artifact_sha256"]
            expected.setdefault(label, result["binary_sha256"])
            expected.setdefault("client", result["client_sha256"])
            result["artifact_identity_unchanged"] = (result["binary_sha256"] == expected[label]
                                                     and result["client_sha256"] == expected["client"])
            if not result["artifact_identity_unchanged"]:
                result["status"] = "failed"
            save_json(round_output / str(number) / "result.json", result)
            round_result["scenarios"].append(result)
            save_json(output / "comparison.json", summary)
        round_result["status"] = ("passed" if all(item["status"] == "passed"
                                                 for item in round_result["scenarios"]) else "failed")
        save_json(output / "comparison.json", summary)
    summary["status"] = "passed" if all(item["status"] == "passed" for item in summary["rounds"]) else "failed"
    save_json(output / "comparison.json", summary)
    return summary


def prepare_paths(args):
    paths = {name: getattr(args, name).resolve(strict=True)
             for name in ("baseline", "updated", "client")}
    require(all(path.is_file() and os.access(path, os.X_OK) for path in paths.values()),
            "tcp_overhead_executables")
    output = args.output.absolute()
    require(not output.exists() and not output.is_symlink(), "tcp_overhead_new_output")
    require(output.parent.is_dir(), "tcp_overhead_output_parent")
    for parent in (output.parent, *output.parent.parents):
        info = parent.lstat()
        require(stat.S_ISDIR(info.st_mode) and not parent.is_symlink()
                and info.st_uid in (0, os.geteuid())
                and (not info.st_mode & 0o022 or info.st_mode & stat.S_ISVTX),
                "tcp_overhead_output_ancestor_permissions")
    output.mkdir(mode=0o700)
    return paths, output


def main():
    os.umask(0o077)

    def terminate(signum, frame):
        raise InterruptedError("tcp_overhead_termination")

    signal.signal(signal.SIGTERM, terminate)
    parser = argparse.ArgumentParser(allow_abbrev=False)
    for name in ("baseline", "updated", "client", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--half-close-after-send", action="store_true")
    parser.add_argument("--profile", choices=PROFILES)
    parser.add_argument("--scenario", choices=SCENARIOS)
    args = parser.parse_args()
    try:
        paths, output = prepare_paths(args)
        result = run_comparison(paths, output, args.half_close_after_send,
                                profile=args.profile, scenario=args.scenario)
        failed = result["status"] != "passed"
        print("FAILED tcp_overhead" if failed else "COMPLETED tcp_overhead")
        return int(failed)
    except (Exception, KeyboardInterrupt) as error:
        print("FAILED tcp_overhead " + type(error).__name__)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
