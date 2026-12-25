"""Parser/mocked workload tests; run remotely, separately from real ABBA tests."""
from pathlib import Path
import tempfile
import threading
import types
import unittest
from unittest.mock import Mock, patch

import resource_profile as resources


def proc_stat(pid=123, user=10, system=20, started=30, comm="jz ) node"):
    # Exact fields 3..22, including deliberately large waited-child times.
    fields = ["S"] + ["0"] * 19
    fields[11], fields[12] = str(user), str(system)
    fields[13], fields[14] = "999999", "999999"
    fields[19] = str(started)
    return f"{pid} ({comm}) " + " ".join(fields) + "\n"


def snapshot(at=1, user=10, system=20, rss=4096, pss=3072, fds=20, tasks=4):
    return {"user_ticks": user, "system_ticks": system, "starttime_ticks": 30,
            "at_seconds": at, "rss_kib": rss, "pss_kib": pss,
            "fd_count": fds, "task_count": tasks}


class ResourceParsingTests(unittest.TestCase):
    def test_stat_handles_parentheses_and_excludes_waited_children(self):
        self.assertEqual(resources.parse_stat(proc_stat(), 123),
                         {"user_ticks": 10, "system_ticks": 20, "starttime_ticks": 30})

    def test_stat_rejects_changed_pid_truncation_negative_and_dead_process(self):
        for text in (proc_stat(pid=124), "123 no-parens", "123 (jz) S 1",
                     proc_stat(user=-1), proc_stat().replace(") S ", ") Z ")):
            with self.subTest(text=text), self.assertRaises(resources.ResourceError):
                resources.parse_stat(text, 123)

    def test_rollup_uses_only_exact_rss_pss_and_requires_both(self):
        text = "0000-ffff ---p [rollup]\nRss: 40 kB\nPss: 30 kB\nPss_Dirty: 25 kB\n"
        self.assertEqual(resources.parse_rollup(text), {"rss_kib": 40, "pss_kib": 30})
        for invalid in ("Rss: 40 kB\n", "Rss: 40 KB\nPss: 30 kB\n",
                        text + "Rss: 40 kB\n", "Rss: -1 kB\nPss: 30 kB\n"):
            with self.subTest(text=invalid), self.assertRaises(resources.ResourceError):
                resources.parse_rollup(invalid)

    def test_reader_uses_popen_pid_and_checks_identity_around_memory_read(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            proc = root / "123"
            proc.mkdir()
            (proc / "stat").write_text(proc_stat())
            (proc / "smaps_rollup").write_text("Rss: 40 kB\nPss: 30 kB\n")
            for name in ("fd", "task"):
                (proc / name).mkdir()
                (proc / name / "123").touch()
                (proc / name / "ignore").touch()
            process = types.SimpleNamespace(pid=123, poll=lambda: None)
            reader = resources.ProcessReader(process, root, clock_ticks=100)
            sample = reader.snapshot()
            self.assertEqual((sample["fd_count"], sample["task_count"]), (1, 1))
            self.assertEqual((sample["rss_kib"], sample["pss_kib"]), (40, 30))
            (proc / "stat").write_text(proc_stat(started=31))
            with self.assertRaisesRegex(resources.ResourceError, "^process_identity_changed$"):
                reader.snapshot()
            process.poll = lambda: 0
            with self.assertRaisesRegex(resources.ResourceError, "^process_exited$"):
                reader.snapshot()

    def test_reader_rejects_identity_change_during_snapshot(self):
        process = types.SimpleNamespace(pid=123, poll=lambda: None)
        reader = resources.ProcessReader(process, clock_ticks=100)
        with patch.object(Path, "read_text", side_effect=[proc_stat(), "Rss: 40 kB\nPss: 30 kB\n",
                                                         proc_stat(started=31)]), \
                patch.object(Path, "iterdir", return_value=iter(())):
            with self.assertRaisesRegex(resources.ResourceError, "^process_identity_changed$"):
                reader.snapshot()


class ResourceSamplerTests(unittest.TestCase):
    def reader(self, values):
        return types.SimpleNamespace(clock_ticks=100, snapshot=Mock(side_effect=values))

    def assert_sampler_stopped(self):
        self.assertFalse(any(thread.name == "srnodes-resource-sampler"
                             for thread in threading.enumerate()))

    def test_cpu_units_raw_ticks_and_sampled_max_are_preserved(self):
        result = {}
        reader = self.reader([snapshot(at=1), snapshot(at=2, rss=8000),
                              snapshot(at=3, user=40, system=30, rss=5000)])
        sampler = resources.ProcessSampler(reader, result)
        sampler.capture("start")
        sampler.capture("periodic")
        sampler.stop()
        self.assertEqual(result["status"], "passed")
        self.assertEqual(result["cpu_ticks_delta"], 40)
        self.assertEqual(result["cpu_seconds"], 0.4)
        self.assertEqual(result["wall_seconds"], 2)
        self.assertEqual(result["memory"]["rss_kib"], {"start": 4096, "end": 5000, "sampled_max": 8000})

    def test_missing_sample_fails_and_never_substitutes_zero(self):
        result = {}
        sampler = resources.ProcessSampler(self.reader([PermissionError("private-path"), snapshot()]), result)
        sampler.capture("start")
        sampler.stop()
        self.assertEqual(result["status"], "failed")
        self.assertIsNone(result["cpu_seconds"])
        self.assertIsNone(result["memory"]["rss_kib"]["start"])
        self.assertNotIn("private-path", str(result))
        self.assertEqual(result["errors"], [{"stage": "start", "error_type": "PermissionError"}])

    def test_regressed_cpu_is_a_failure_not_negative_normalized_cpu(self):
        result = {}
        sampler = resources.ProcessSampler(self.reader([snapshot(), snapshot(at=2, user=9)]), result)
        sampler.capture("start")
        sampler.stop()
        self.assertEqual(result["status"], "failed")
        self.assertIsNone(result["cpu_seconds"])

    def test_workload_failure_keeps_metrics_and_stops_sampler(self):
        result = {}
        reader = self.reader([snapshot(), snapshot(at=2)])
        with patch.object(resources, "SAMPLE_SECONDS", 3600):
            resources.measured(reader, result, Mock(side_effect=ValueError("private-message")))
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["resources"]["status"], "passed")
        self.assertNotIn("private-message", str(result))
        self.assertEqual(len(result["resources"]["samples"]), 2)
        self.assert_sampler_stopped()

    def test_interruption_keeps_partial_result_and_joins_sampler(self):
        result = {}
        reader = self.reader([snapshot(), snapshot(at=2)])
        with patch.object(resources, "SAMPLE_SECONDS", 3600):
            with self.assertRaises(InterruptedError):
                resources.measured(reader, result, Mock(side_effect=InterruptedError()))
        self.assertEqual(result["status"], "failed")
        self.assertEqual(len(result["resources"]["samples"]), 2)
        self.assert_sampler_stopped()


class EchoStream:
    def __init__(self):
        self.pending = b""
        self.closed = False

    def sendall(self, payload):
        self.pending += payload

    def recv(self, size):
        result, self.pending = self.pending[:size], self.pending[size:]
        return result

    def shutdown(self, how):
        pass

    def close(self):
        self.closed = True


class ResourceWorkloadTests(unittest.TestCase):
    def fixture(self):
        streams = []

        def tcp(name, payload, keep, wait_for_target):
            self.assertTrue(keep)
            self.assertFalse(wait_for_target)
            stream = EchoStream()
            streams.append(stream)
            return stream

        return types.SimpleNamespace(runtime=types.SimpleNamespace(pid=123), tcp=Mock(side_effect=tcp),
                                     health=Mock(return_value={"active_connections": 0})), streams

    @staticmethod
    def measured(reader, result, operation):
        result["resources"] = {"status": "passed", "cpu_seconds": 2}
        try:
            operation(result)
            result["status"] = "passed"
        except Exception as error:
            result["status"] = "failed"
            result["error"] = resources.error_record("workload", error)

    def test_fixed_load_counts_units_no_half_close_and_held_cleanup(self):
        fixture, streams = self.fixture()
        fixture.health.side_effect = [{"active_connections": value} for value in (1, 33, 33)]
        reader = types.SimpleNamespace(starttime=30, snapshot=Mock(side_effect=[snapshot(),
                                       snapshot(rss=8192, fds=84), snapshot()]))
        result, exchange, transfer = {}, Mock(return_value=1.5), Mock(return_value={"bytes_each_direction": resources.BULK_BYTES})
        with patch.object(resources, "ProcessReader", return_value=reader), \
                patch.object(resources, "measured", side_effect=self.measured), \
                patch.object(resources.time, "sleep"):
            resources.run_resource_profile(fixture, "chacha", result, exchange, transfer)
        self.assertEqual(result["status"], "passed")
        self.assertEqual(exchange.call_count, 512)
        transfer.assert_called_once_with(fixture, "chacha", size=32 * 1024 * 1024, half_close_after_send=False)
        self.assertEqual(result["phases"]["connections"]["cpu_seconds_per_completed_connection"], 2 / 512)
        self.assertEqual(result["phases"]["bulk"]["cpu_seconds_per_bidirectional_payload_mib"], 2 / 64)
        self.assertEqual(result["phases"]["held_connections"]["completed_connections"], 32)
        snapshots = result["phases"]["held_connections"]["snapshots"]
        self.assertEqual([snapshots[label]["health_active_connections"]
                          for label in ("before", "held", "after_close")], [1, 33, 33])
        self.assertEqual(len(streams), 32)
        self.assertTrue(all(stream.closed for stream in streams))

    def test_connection_failure_stays_failed_and_unfinished_work_is_counted(self):
        fixture, streams = self.fixture()
        reader = types.SimpleNamespace(starttime=30, snapshot=Mock(side_effect=[snapshot(), snapshot(), snapshot()]))
        result = {}
        with patch.object(resources, "ProcessReader", return_value=reader), \
                patch.object(resources, "measured", side_effect=self.measured), \
                patch.object(resources.time, "sleep"):
            resources.run_resource_profile(fixture, "chacha", result,
                                           Mock(side_effect=[1.5, EOFError()]), Mock(return_value={}))
        self.assertEqual(result["status"], "failed")
        connections = result["phases"]["connections"]
        self.assertEqual(connections["completed_connections"], 1)
        self.assertEqual(connections["attempted_connections"], 2)
        self.assertEqual(connections["not_attempted_connections"], 510)
        self.assertEqual(connections["not_completed_connections"], 511)
        self.assertIsNone(connections["cpu_seconds_per_completed_connection"])
        self.assertTrue(all(stream.closed for stream in streams))

    def test_held_snapshot_failure_closes_every_retained_connection(self):
        fixture, streams = self.fixture()
        reader = types.SimpleNamespace(snapshot=Mock(side_effect=[snapshot(), PermissionError(), snapshot()]))
        result = {}
        with patch.object(resources.time, "sleep"):
            resources.held_memory(fixture, "chacha", reader, result)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["completed_connections"], 32)
        self.assertTrue(all(stream.closed for stream in streams))
        self.assertIn("after_close", result["snapshots"])

    def test_missing_health_is_failed_and_partial_memory_is_preserved(self):
        fixture, _ = self.fixture()
        fixture.health.return_value = None
        reader = types.SimpleNamespace(snapshot=Mock(side_effect=[snapshot(), snapshot()]))
        result = {}
        resources.held_memory(fixture, "chacha", reader, result)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["snapshots"]["before"]["rss_kib"], 4096)
        self.assertIsNone(result["snapshots"]["before"]["health_active_connections"])
        self.assertEqual(result["completed_connections"], 0)

    def test_profile_interruption_preserves_completed_work_and_resource_samples(self):
        fixture, _ = self.fixture()
        reader = types.SimpleNamespace(clock_ticks=100, starttime=30,
                                       snapshot=Mock(side_effect=[snapshot(), snapshot(at=2)]))
        result = {}
        transfer = Mock()
        with patch.object(resources, "ProcessReader", return_value=reader), \
                patch.object(resources, "SAMPLE_SECONDS", 3600):
            with self.assertRaises(InterruptedError):
                resources.run_resource_profile(fixture, "chacha", result,
                                               Mock(side_effect=[1.5, InterruptedError()]), transfer)
        self.assertEqual(result["status"], "failed")
        connections = result["phases"]["connections"]
        self.assertEqual(connections["completed_connections"], 1)
        self.assertEqual(connections["attempted_connections"], 2)
        self.assertEqual(len(connections["resources"]["samples"]), 2)
        self.assertFalse(any(thread.name == "srnodes-resource-sampler"
                             for thread in threading.enumerate()))
        transfer.assert_not_called()


if __name__ == "__main__":
    unittest.main()
