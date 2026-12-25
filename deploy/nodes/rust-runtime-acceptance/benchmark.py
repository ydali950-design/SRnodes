#!/usr/bin/env python3
"""ABBA comparison through actual Mihomo; requires the loopback-only fixture.

This measures this synthetic path, including the client and echo server. It is
not an Internet bandwidth test or a maximum-runtime-throughput claim.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import math
import os
from pathlib import Path
import signal
import socket
import stat
import threading
import time

from run import Fixture, USER_AGENT, private_write, recv_exact, require, socks_open
from resource_profile import run_resource_profile


PROFILES = ("chacha", "aes256", "host", "protocol")


def distribution(samples):
    ordered = sorted(samples)
    return {"samples": samples, "count": len(samples),
            "p50": ordered[math.ceil(len(ordered) * 0.50) - 1] if samples else None,
            "p95": ordered[math.ceil(len(ordered) * 0.95) - 1] if samples else None}


def exchange(fixture, name, payload):
    started = time.perf_counter()
    fixture.tcp(name, payload, wait_for_target=False)
    return (time.perf_counter() - started) * 1000


def transfer(fixture, name, size=4 * 1024 * 1024, half_close_after_send=False):
    info = fixture.client_info[name]
    marker = fixture.mark()
    stream, _ = socks_open(info["port"], 1, fixture.targets[info["uid"]]["tcp"])
    stream.settimeout(15)
    sender = None
    errors = []
    payload = bytes(range(256)) * (size // 256)
    try:
        fixture.wait(lambda: any(e["user_id"] == info["uid"]
                                for e in fixture.event_list("target_accept", marker)),
                     "benchmark_transfer_target_ready", seconds=5)

        def send():
            try:
                stream.sendall(payload)
                if half_close_after_send:
                    stream.shutdown(socket.SHUT_WR)
            except Exception as error:
                errors.append(type(error).__name__)

        started = time.perf_counter()
        sender = threading.Thread(target=send, daemon=True)
        sender.start()
        received = recv_exact(stream, size)
        elapsed = time.perf_counter() - started
        sender.join(timeout=16)
        require(not sender.is_alive() and not errors, "benchmark_transfer_sender")
        require(hashlib.sha256(received).digest() == hashlib.sha256(payload).digest(),
                "benchmark_transfer_content")
        return {"bytes_each_direction": size, "elapsed_seconds": elapsed,
                "echo_payload_mib_per_second": size / (1024 * 1024) / elapsed}
    finally:
        try:
            stream.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        stream.close()
        if sender:
            sender.join(timeout=16)
            require(not sender.is_alive(), "benchmark_sender_cleanup")


def attempt(operation):
    try:
        return {"status": "passed", "value": operation()}
    except InterruptedError:
        raise
    except Exception as error:
        # Error text may contain addresses; publish only the exception class.
        return {"status": "failed", "error_type": type(error).__name__}


def round_run(binary, client, output, half_close_after_send=False, resource_profile=False):
    output.mkdir(mode=0o700)
    fixture = Fixture(binary, client, output)
    metrics = {}
    interrupted = False
    try:
        fixture.setup()
        for reservation in fixture.reservations:
            for item in reservation:
                item.close()
        fixture.runtime = fixture.spawn("runtime", [str(binary), "run", "--config",
                                        str(fixture.config)], env=fixture.env)
        fixture.wait(lambda: fixture.ready(), "benchmark_runtime_ready", seconds=18)
        fixture.start_client("chacha", fixture.rows[0])
        fixture.start_client("aes256", fixture.rows[1])
        fixture.start_client("host", fixture.rows[0], fixture.rows[2])
        fixture.start_client("protocol", fixture.rows[1], fixture.rows[3])
        for name in PROFILES:
            warm = attempt(lambda: exchange(fixture, name, b"warmup"))
            small = [attempt(lambda: exchange(fixture, name, b"connect-latency"))
                     for _ in range(16)]
            # No target-ready barrier: preserve the immediate-large-payload path.
            large = [attempt(lambda: exchange(fixture, name, b"L" * 188416))
                     for _ in range(3)]
            barrier = threading.Barrier(16)

            def concurrent_probe(_):
                def probe():
                    barrier.wait(timeout=10)
                    return exchange(fixture, name, b"C" * 16384)
                return attempt(probe)

            started = time.perf_counter()
            with ThreadPoolExecutor(max_workers=16) as pool:
                concurrent = list(pool.map(concurrent_probe, range(16)))
            metrics[name] = {
                "warmup": warm,
                "connect_first_echo_ms": distribution(
                    [x["value"] for x in small if x["status"] == "passed"]),
                "connect_results": small,
                "immediate_large_payload_results": large,
                "concurrent_connections": 16,
                "concurrent_elapsed_seconds": time.perf_counter() - started,
                "concurrent_results": concurrent,
                "sustained_transfer": attempt(lambda: transfer(
                    fixture, name, half_close_after_send=half_close_after_send)),
                "half_close_after_send": half_close_after_send,
                "udp_echo": attempt(lambda: fixture.udp(name, b"udp-regression")),
            }
            if resource_profile:
                # Attach before running: partial results survive interruption.
                resources = metrics[name]["resource_profile"] = {}
                run_resource_profile(fixture, name, resources, exchange, transfer)
        fixture.check("health_after_load", bool(fixture.ready()))
        requests = fixture.event_list("request")
        fixture.check("synthetic_api_contract_and_branded_agent",
                      bool(requests) and all(x["contract"] and x["user_agent"] == USER_AGENT
                                             for x in requests))
        failed_measurements = 0
        for measurements in metrics.values():
            results = [measurements["warmup"], measurements["sustained_transfer"],
                       measurements["udp_echo"], *measurements["connect_results"],
                       *measurements["immediate_large_payload_results"],
                       *measurements["concurrent_results"]]
            if resource_profile:
                results.append(measurements["resource_profile"])
            failed_measurements += sum(item["status"] != "passed" for item in results)
        fixture.result["failed_measurements"] = failed_measurements
        fixture.result["status"] = "failed" if failed_measurements else "passed"
    except BaseException as error:
        fixture.result["status"] = "failed"
        fixture.result["failure_type"] = type(error).__name__
        interrupted = isinstance(error, (InterruptedError, KeyboardInterrupt, SystemExit))
    finally:
        previous = {item: signal.signal(item, signal.SIG_IGN)
                    for item in (signal.SIGTERM, signal.SIGINT)}
        try:
            cleaned = fixture.cleanup()
        except BaseException as error:
            cleaned = False
            fixture.result["cleanup_failure_type"] = type(error).__name__
        if not cleaned:
            fixture.result["status"] = "failed"
        try:
            logs = b"\n".join(path.read_bytes() for path in output.glob("*.log"))
            fixture.check("final_logs_redact_synthetic_secrets",
                          all(value.encode() not in logs for value in fixture.sensitive))
            requests = fixture.event_list("request")
            fixture.check("final_api_contract_and_branded_agent",
                          bool(requests) and all(x["contract"] and x["user_agent"] == USER_AGENT
                                                 for x in requests))
        except Exception:
            fixture.result["status"] = "failed"
            fixture.result["final_contract_or_redaction_failed"] = True
        fixture.result["metrics"] = metrics
        fixture.result["finished"] = time.time()
        fixture.save()
        for item, handler in previous.items():
            signal.signal(item, handler)
    if interrupted:
        raise InterruptedError("benchmark_interrupted_after_cleanup")
    return fixture.result


def main():
    os.umask(0o077)
    def terminate(signum, frame):
        raise InterruptedError("benchmark_termination")
    signal.signal(signal.SIGTERM, terminate)
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--updated", type=Path, required=True)
    parser.add_argument("--client", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--half-close-after-send", action="store_true")
    parser.add_argument("--resource-profile", action="store_true")
    args = parser.parse_args()
    paths = {name: getattr(args, name).resolve(strict=True)
             for name in ("baseline", "updated", "client")}
    require(all(path.is_file() and os.access(path, os.X_OK) for path in paths.values()),
            "benchmark_executables")
    args.output = args.output.absolute()
    require(not args.output.exists() and not args.output.is_symlink(), "benchmark_new_output")
    require(args.output.parent.is_dir(), "benchmark_output_parent")
    for parent in (args.output.parent, *args.output.parent.parents):
        info = parent.lstat()
        require(stat.S_ISDIR(info.st_mode) and not parent.is_symlink()
                and info.st_uid in (0, os.geteuid())
                and (not info.st_mode & 0o022 or info.st_mode & stat.S_ISVTX),
                "benchmark_output_ancestor_permissions")
    args.output.mkdir(mode=0o700)
    rounds = []
    for index, label in enumerate(("baseline", "updated", "updated", "baseline")):
        result = round_run(paths[label], paths["client"], args.output / f"{index}-{label}",
                           half_close_after_send=args.half_close_after_send,
                           resource_profile=args.resource_profile)
        rounds.append({"label": label, "result": result})
        private_write(args.output / f"round-{index}.json", json.dumps(rounds[-1], indent=2))
    summary = {"scope": "isolated_loopback_actual_mihomo_ABBA",
               "half_close_after_send": args.half_close_after_send,
               "limitations": ["includes_client_and_echo_fixture_overhead",
                               "not_internet_bandwidth", "not_maximum_runtime_throughput"],
               "rounds": rounds}
    if args.resource_profile:
        summary["resource_profile"] = True
    private_write(args.output / "comparison.json", json.dumps(summary, indent=2))
    failed = any(r["result"]["status"] != "passed" for r in rounds)
    print("FAILED benchmark_fixture" if failed else "COMPLETED benchmark_comparison")
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
