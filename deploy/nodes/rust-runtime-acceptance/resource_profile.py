"""Optional Linux process measurements for the isolated benchmark fixture."""
import os
from pathlib import Path
import socket
import threading
import time

from run import recv_exact, require


CONNECTIONS = 512
BULK_BYTES = 32 * 1024 * 1024
HELD_CONNECTIONS = 32
SAMPLE_SECONDS = 0.25
MEMORY_FIELDS = ("rss_kib", "pss_kib", "fd_count", "task_count")


class ResourceError(Exception):
    """Messages are fixed categories, never /proc contents or private paths."""


def error_record(stage, error):
    result = {"stage": stage, "error_type": type(error).__name__}
    if isinstance(error, ResourceError):
        result["reason"] = str(error)
    return result


def parse_stat(text, expected_pid):
    # comm (field 2) may contain spaces and ')'. The fields after its last ')'
    # begin at field 3: utime=14, stime=15, starttime=22 in proc_pid_stat(5).
    opening, closing = text.find("("), text.rfind(")")
    if opening < 1 or closing <= opening:
        raise ResourceError("stat_shape")
    try:
        pid = int(text[:opening].strip())
        fields = text[closing + 1:].split()
        values = [int(fields[index]) for index in (11, 12, 19)]
    except (ValueError, IndexError):
        raise ResourceError("stat_fields") from None
    if pid != expected_pid or any(value < 0 for value in values):
        raise ResourceError("stat_identity_or_counter")
    if fields[0] in ("Z", "X", "x"):
        raise ResourceError("process_exited")
    return {"user_ticks": values[0], "system_ticks": values[1],
            "starttime_ticks": values[2]}


def parse_rollup(text):
    result = {}
    for line in text.splitlines():
        fields = line.split()
        if not fields or fields[0] not in ("Rss:", "Pss:"):
            continue
        key = {"Rss:": "rss_kib", "Pss:": "pss_kib"}[fields[0]]
        if key in result or len(fields) != 3 or fields[2] != "kB":
            raise ResourceError("smaps_rollup_shape")
        try:
            value = int(fields[1])
        except ValueError:
            raise ResourceError("smaps_rollup_value") from None
        if value < 0:
            raise ResourceError("smaps_rollup_value")
        result[key] = value
    if set(result) != {"rss_kib", "pss_kib"}:
        raise ResourceError("smaps_rollup_missing_fields")
    return result


class ProcessReader:
    def __init__(self, process, proc_root=Path("/proc"), clock_ticks=None):
        self.process = process
        self.pid = process.pid
        self.directory = proc_root / str(self.pid)
        self.clock_ticks = os.sysconf("SC_CLK_TCK") if clock_ticks is None else clock_ticks
        if self.clock_ticks <= 0:
            raise ResourceError("clock_ticks_invalid")
        self.starttime = None

    def stat(self):
        if self.process.poll() is not None:
            raise ResourceError("process_exited")
        result = parse_stat((self.directory / "stat").read_text(), self.pid)
        if self.starttime is None:
            self.starttime = result["starttime_ticks"]
        if result["starttime_ticks"] != self.starttime:
            raise ResourceError("process_identity_changed")
        return result

    def snapshot(self):
        self.stat()
        result = parse_rollup((self.directory / "smaps_rollup").read_text())
        # Do not read fd targets, command lines, environment, or mapping names.
        result["fd_count"] = sum(path.name.isdecimal() for path in (self.directory / "fd").iterdir())
        result["task_count"] = sum(path.name.isdecimal() for path in (self.directory / "task").iterdir())
        result.update(self.stat())
        result["at_seconds"] = time.monotonic()
        return result


class ProcessSampler:
    def __init__(self, reader, result):
        self.reader = reader
        self.result = result
        self.stop_event = threading.Event()
        self.thread = None
        result.update(status="running", samples=[], errors=[],
                      sample_interval_seconds=SAMPLE_SECONDS,
                      clock_ticks_per_second=reader.clock_ticks,
                      cpu_resolution_seconds=1 / reader.clock_ticks)

    def capture(self, stage):
        try:
            sample = self.reader.snapshot()
            sample["stage"] = stage
            self.result["samples"].append(sample)
            return sample
        except Exception as error:
            self.result["errors"].append(error_record(stage, error))
            return None

    def start(self):
        self.capture("start")

        def sample():
            while not self.stop_event.wait(SAMPLE_SECONDS):
                self.capture("periodic")

        self.thread = threading.Thread(target=sample, name="srnodes-resource-sampler")
        self.thread.start()

    def stop(self):
        self.stop_event.set()
        if self.thread is not None and self.thread.ident is not None:
            # No network calls occur in this thread. Join before fixture.cleanup
            # can terminate the measured Popen or remove its private directory.
            self.thread.join()
        self.capture("end")
        samples = self.result["samples"]
        self.result["memory"] = {
            field: {"start": samples[0][field] if samples[0]["stage"] == "start" else None,
                    "end": samples[-1][field] if samples[-1]["stage"] == "end" else None,
                    "sampled_max": max(sample[field] for sample in samples)}
            for field in MEMORY_FIELDS
        } if samples else None
        self.result.update(cpu_ticks_delta=None, cpu_seconds=None, wall_seconds=None)
        if not self.result["errors"] and len(samples) >= 2:
            first, last = samples[0], samples[-1]
            user = last["user_ticks"] - first["user_ticks"]
            system = last["system_ticks"] - first["system_ticks"]
            wall = last["at_seconds"] - first["at_seconds"]
            if min(user, system, wall) < 0:
                self.result["errors"].append(error_record("summary", ResourceError("counter_regressed")))
            else:
                self.result.update(cpu_ticks_delta=user + system,
                                   cpu_user_seconds=user / self.reader.clock_ticks,
                                   cpu_system_seconds=system / self.reader.clock_ticks,
                                   cpu_seconds=(user + system) / self.reader.clock_ticks,
                                   wall_seconds=wall)
        self.result["status"] = "failed" if self.result["errors"] else "passed"


def measured(reader, result, operation):
    result.update(status="running", resources={})
    sampler = ProcessSampler(reader, result["resources"])
    try:
        sampler.start()
        operation(result)
        result["status"] = "passed"
    except BaseException as error:
        result["status"] = "failed"
        result["error"] = error_record("workload", error)
        if isinstance(error, (InterruptedError, KeyboardInterrupt, SystemExit)):
            raise
    finally:
        sampler.stop()
        if result["resources"]["status"] != "passed":
            result["status"] = "failed"


def held_memory(fixture, name, reader, result):
    result.update(status="running", requested_connections=HELD_CONNECTIONS,
                  completed_connections=0, snapshots={}, errors=[])
    streams = []
    payload = b"resource-held-connection"

    def take_snapshot(label):
        sample = result["snapshots"][label] = reader.snapshot()
        sample["health_active_connections"] = None
        health = fixture.health()
        sample["health_read_at_seconds"] = time.monotonic()
        if health is None or type(health["active_connections"]) is not int or health["active_connections"] < 0:
            raise ResourceError("health_active_connections_unavailable")
        # The daemon refreshes this once per second and includes UDP
        # associations. It is evidence, not an instantaneous TCP-only count.
        sample["health_active_connections"] = health["active_connections"]

    try:
        take_snapshot("before")
        for _ in range(HELD_CONNECTIONS):
            stream = fixture.tcp(name, payload, keep=True, wait_for_target=False)
            streams.append(stream)
            result["completed_connections"] += 1
        # Hold the completed connections for a fixed interval, then verify all
        # streams on both sides of the memory snapshot without half-closing.
        time.sleep(1)
        for stream in streams:
            stream.sendall(payload)
            require(recv_exact(stream, len(payload)) == payload, "resource_held_echo")
        take_snapshot("held")
        for stream in streams:
            stream.sendall(payload)
            require(recv_exact(stream, len(payload)) == payload, "resource_held_echo_after_snapshot")
        before, held = result["snapshots"]["before"], result["snapshots"]["held"]
        result["held_minus_before"] = {field: held[field] - before[field] for field in MEMORY_FIELDS}
        result["status"] = "passed"
    except BaseException as error:
        result["status"] = "failed"
        result["errors"].append(error_record("held_connections", error))
        if isinstance(error, (InterruptedError, KeyboardInterrupt, SystemExit)):
            raise
    finally:
        for stream in streams:
            try:
                stream.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                stream.close()
            except Exception as error:
                result["errors"].append(error_record("held_close", error))
        try:
            take_snapshot("after_close")
        except Exception as error:
            result["errors"].append(error_record("after_close", error))
        if result["errors"]:
            result["status"] = "failed"


def run_resource_profile(fixture, name, result, exchange, transfer):
    """Mutate the attached result so interruption cannot discard prior samples."""
    result.update(status="running", phases={}, runtime_pid=fixture.runtime.pid,
                  cpu_scope="runtime_process_only_including_background_work",
                  half_close_after_send=False)
    try:
        reader = ProcessReader(fixture.runtime)
        connections = result["phases"]["connections"] = {
            "requested_connections": CONNECTIONS, "attempted_connections": 0,
            "completed_connections": 0,
            "payload_bytes_each_direction_per_connection": len(b"resource-connect"),
            "first_echo_ms": [],
        }

        def connect_load(part):
            for _ in range(CONNECTIONS):
                part["attempted_connections"] += 1
                part["first_echo_ms"].append(exchange(fixture, name, b"resource-connect"))
                part["completed_connections"] += 1

        measured(reader, connections, connect_load)
        connections["not_attempted_connections"] = CONNECTIONS - connections["attempted_connections"]
        connections["not_completed_connections"] = CONNECTIONS - connections["completed_connections"]
        connections["cpu_seconds_per_completed_connection"] = (
            connections["resources"]["cpu_seconds"] / CONNECTIONS
            if connections["status"] == "passed" else None)
        bulk = result["phases"]["bulk"] = {
            "requested_bytes_each_direction": BULK_BYTES, "completed_bidirectional_payload_bytes": 0,
        }

        def bulk_load(part):
            part["transfer"] = transfer(fixture, name, size=BULK_BYTES, half_close_after_send=False)
            part["completed_bidirectional_payload_bytes"] = 2 * BULK_BYTES

        measured(reader, bulk, bulk_load)
        bulk["cpu_seconds_per_bidirectional_payload_mib"] = (
            bulk["resources"]["cpu_seconds"] / (2 * BULK_BYTES / (1024 * 1024))
            if bulk["status"] == "passed" else None)
        held = result["phases"]["held_connections"] = {}
        held_memory(fixture, name, reader, held)
        result["runtime_starttime_ticks"] = reader.starttime
        result["status"] = "passed" if all(part["status"] == "passed"
                                             for part in result["phases"].values()) else "failed"
    except BaseException as error:
        result["status"] = "failed"
        result["error"] = error_record("profile", error)
        if isinstance(error, (InterruptedError, KeyboardInterrupt, SystemExit)):
            raise
