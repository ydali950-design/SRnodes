"""Mocked TCP benchmark contract tests; execute only in the remote test environment."""
from pathlib import Path
import json
import socket
import tempfile
import threading
import types
import unittest
from unittest.mock import Mock, patch

import tcp_overhead as overhead
from run import Failure, USER_AGENT


class EchoStream:
    def __init__(self, corrupt=False, send_failure=False):
        self.condition = threading.Condition()
        self.pending = bytearray()
        self.closed = False
        self.write_closed = False
        self.corrupt = corrupt
        self.send_failure = send_failure
        self.chunk_lengths = []
        self.shutdowns = []

    def settimeout(self, seconds):
        self.timeout = seconds

    def sendall(self, data):
        with self.condition:
            if self.send_failure:
                self.closed = True
                self.condition.notify_all()
                raise OSError("private-message-must-not-be-recorded")
            self.chunk_lengths.append(len(data))
            self.pending.extend(data)
            self.condition.notify_all()

    def recv(self, size):
        with self.condition:
            self.condition.wait_for(lambda: bool(self.pending) or self.closed or self.write_closed, timeout=2)
            data = bytes(self.pending[:size])
            del self.pending[:size]
            if self.corrupt and data:
                data = bytes([data[0] ^ 1]) + data[1:]
            return data

    def shutdown(self, how):
        with self.condition:
            self.shutdowns.append(how)
            if how == socket.SHUT_RDWR:
                self.closed = True
            elif how == socket.SHUT_WR:
                self.write_closed = True
            self.condition.notify_all()

    def close(self):
        with self.condition:
            self.closed = True
            self.condition.notify_all()


def transfer_fixture():
    return types.SimpleNamespace(
        client_info={"chacha": {"port": 10001, "uid": 1101}},
        targets={1101: {"tcp": 10002}}, mark=Mock(return_value=0),
        event_list=Mock(return_value=[{"user_id": 1101}]),
        wait=Mock(side_effect=lambda predicate, *args, **kwargs: predicate()))


class TransferTests(unittest.TestCase):
    def assert_sender_stopped(self):
        self.assertFalse(any(thread.name == "srnodes-tcp-overhead-sender"
                             for thread in threading.enumerate()))

    def test_exact_payload_and_non_multiple_final_chunk_are_verified(self):
        stream, result = EchoStream(), {}
        with patch.object(overhead, "socks_open", return_value=(stream, None)):
            overhead.transfer(transfer_fixture(), "chacha", 1024, result, size=10003)
        self.assertEqual(stream.chunk_lengths, [1024] * 9 + [787])
        self.assertEqual(result["completed_sendall_bytes"], 10003)
        self.assertEqual(result["received_bytes"], 10003)
        self.assertEqual(result["verified_received_bytes"], 10003)
        self.assertEqual(result["completed_bidirectional_payload_bytes"], 20006)
        self.assertEqual(result["sendall_calls"], 10)
        self.assertEqual(result["sender_errors"], [])
        self.assertNotIn(socket.SHUT_WR, stream.shutdowns)
        self.assertTrue(stream.closed)
        self.assert_sender_stopped()

    def test_optional_half_close_occurs_after_complete_send(self):
        stream, result = EchoStream(), {}
        with patch.object(overhead, "socks_open", return_value=(stream, None)):
            overhead.transfer(transfer_fixture(), "chacha", 32768, result, size=65537,
                              half_close_after_send=True)
        self.assertEqual(stream.chunk_lengths, [32768, 32768, 1])
        self.assertEqual(stream.shutdowns, [socket.SHUT_WR, socket.SHUT_RDWR])
        self.assertEqual(result["verified_received_bytes"], 65537)
        self.assertTrue(result["eof_after_half_close"])
        self.assert_sender_stopped()

    def test_content_corruption_retains_partial_counts_and_cleans_up(self):
        stream, result = EchoStream(corrupt=True), {}
        with patch.object(overhead, "socks_open", return_value=(stream, None)):
            with self.assertRaisesRegex(Failure, "^tcp_overhead_content$"):
                overhead.transfer(transfer_fixture(), "chacha", 1024, result, size=4096)
        self.assertGreater(result["received_bytes"], 0)
        self.assertEqual(result["verified_received_bytes"], 0)
        self.assertNotIn("completed_bidirectional_payload_bytes", result)
        self.assertTrue(stream.closed)
        self.assert_sender_stopped()

    def test_failed_sendall_never_counts_unknown_partial_prefix(self):
        stream, result = EchoStream(send_failure=True), {}
        with patch.object(overhead, "socks_open", return_value=(stream, None)):
            with self.assertRaises(Failure):
                overhead.transfer(transfer_fixture(), "chacha", 1024, result, size=4096)
        self.assertEqual(result["completed_sendall_bytes"], 0)
        self.assertEqual(result["sender_errors"], ["OSError"])
        self.assertNotIn("private-message", str(result))
        self.assertTrue(stream.closed)
        self.assert_sender_stopped()

    def test_target_barrier_failure_closes_stream_without_sender(self):
        stream, fixture = EchoStream(), transfer_fixture()
        fixture.wait.side_effect = InterruptedError()
        with patch.object(overhead, "socks_open", return_value=(stream, None)):
            with self.assertRaises(InterruptedError):
                overhead.transfer(fixture, "chacha", 1024, {}, size=4096)
        self.assertEqual(stream.chunk_lengths, [])
        self.assertTrue(stream.closed)
        self.assert_sender_stopped()


class MatrixTests(unittest.TestCase):
    def test_incremental_result_replaces_existing_json_atomically(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "comparison.json"
            overhead.save_json(path, {"status": "running"})
            overhead.save_json(path, {"status": "passed"})
            self.assertEqual(json.loads(path.read_text()), {"status": "passed"})
            self.assertFalse(path.with_suffix(".new").exists())

    def test_fixed_matrix_exact_profiles_rates_sizes_and_chunks(self):
        matrix = overhead.workloads()
        self.assertEqual(len(matrix), 24)
        self.assertEqual({item["profile"] for item in matrix}, {"chacha", "aes256", "host", "protocol"})
        self.assertEqual({item["node_speedlimit"] for item in matrix}, {0, 8192, 64})
        self.assertEqual({item["chunk_bytes"] for item in matrix}, {1024, 32768})
        self.assertEqual({item["bytes_each_direction"] for item in matrix}, {32 * 1024 * 1024})
        self.assertEqual(len({tuple(item.values()) for item in matrix}), 24)

    def test_cpu_normalization_uses_gib_and_completed_bidirectional_bytes(self):
        result = {"status": "passed", "resources": {"cpu_seconds": 2},
                  "transfer": {"completed_bidirectional_payload_bytes": 64 * 1024 * 1024}}
        overhead.normalize_cpu(result)
        self.assertEqual(result["cpu_seconds_per_completed_bidirectional_gib"], 32)
        result["status"] = "failed"
        overhead.normalize_cpu(result)
        self.assertIsNone(result["cpu_seconds_per_completed_bidirectional_gib"])

    def test_exact_filters_select_one_case_without_changing_its_load(self):
        self.assertEqual(overhead.workloads("chacha", "0:1024"),
                         [{"profile": "chacha", "node_speedlimit": 0,
                           "chunk_bytes": 1024, "bytes_each_direction": 32 * 1024 * 1024}])
        self.assertEqual(len(overhead.workloads("host")), 6)
        self.assertEqual(len(overhead.workloads(scenario="64:32768")), 4)
        for profile, scenario in (("CHACHA", None), (None, "64:32k"), (None, "064:32768")):
            with self.assertRaises(Failure):
                overhead.workloads(profile, scenario)

    def test_filtered_abba_keeps_order_and_marks_coverage_as_partial(self):
        def scenario(binary, client, output, workload, **kwargs):
            return {"status": "passed", "binary_sha256": binary, "client_sha256": client}

        with tempfile.TemporaryDirectory() as directory, \
                patch.object(overhead, "run_scenario", side_effect=scenario) as run, \
                patch.object(overhead, "save_json"):
            result = overhead.run_comparison({"baseline": "old", "updated": "new", "client": "mihomo"},
                                             Path(directory), profile="chacha", scenario="0:1024")
        self.assertEqual(run.call_count, 4)
        self.assertEqual(result["selection"], {"profile": "chacha", "scenario": "0:1024", "full_matrix": False})
        self.assertEqual([item["label"] for item in result["rounds"]], list(overhead.ABBA))

    def test_abba_has_identical_matrix_fresh_output_and_preserves_failure(self):
        calls = []

        def scenario(binary, client, output, workload, **kwargs):
            calls.append((binary, client, output, dict(workload), kwargs))
            return {"status": "failed" if len(calls) == 25 else "passed",
                    "binary_sha256": binary + "-hash", "client_sha256": "client-hash"}

        with tempfile.TemporaryDirectory() as directory, \
                patch.object(overhead, "run_scenario", side_effect=scenario), \
                patch.object(overhead, "save_json") as save:
            result = overhead.run_comparison({"baseline": "old", "updated": "new", "client": "mihomo"},
                                             Path(directory), half_close_after_send=True)
        self.assertEqual([item["label"] for item in result["rounds"]], list(overhead.ABBA))
        self.assertEqual(len(calls), 96)
        self.assertEqual([calls[index][0] for index in (0, 24, 48, 72)], ["old", "new", "new", "old"])
        self.assertEqual(len({item[2] for item in calls}), 96)
        for start in (24, 48, 72):
            self.assertEqual([item[3] for item in calls[start:start + 24]],
                             [item[3] for item in calls[:24]])
        self.assertTrue(all(item[4] == {"half_close_after_send": True} for item in calls))
        self.assertEqual(result["status"], "failed")
        self.assertEqual([item["status"] for item in result["rounds"]],
                         ["passed", "failed", "passed", "passed"])
        self.assertGreaterEqual(save.call_count, 96)
        self.assertEqual(result["artifact_sha256"],
                         {"baseline": "old-hash", "updated": "new-hash", "client": "client-hash"})

    def test_changing_executable_identity_fails_the_comparison(self):
        count = 0

        def scenario(binary, client, output, workload, **kwargs):
            nonlocal count
            count += 1
            return {"status": "passed", "binary_sha256": binary,
                    "client_sha256": "changed" if count == 2 else "same"}

        with tempfile.TemporaryDirectory() as directory, \
                patch.object(overhead, "workloads", return_value=[overhead.workloads()[0]]), \
                patch.object(overhead, "run_scenario", side_effect=scenario), \
                patch.object(overhead, "save_json"):
            result = overhead.run_comparison({"baseline": "old", "updated": "new", "client": "mihomo"},
                                             Path(directory))
        self.assertEqual(result["status"], "failed")
        self.assertFalse(result["rounds"][1]["scenarios"][0]["artifact_identity_unchanged"])


class FakeFixture:
    instances = []

    def __init__(self, binary, client, output):
        self.output = output
        self.result = {"status": "running", "checks": []}
        self.state = {"node": {"node_speedlimit": 0, "traffic_rate": 1, "mu_only": 0, "sort": 0}}
        self.rows = [{"id": uid} for uid in (1101, 1102, 2101, 2102)]
        self.reservations = []
        self.config, self.env, self.sensitive = output / "runtime.json", {}, []
        self.setup = Mock()
        self.processes = [("runtime", types.SimpleNamespace(poll=lambda: None, returncode=0))]
        self.spawn = Mock(return_value=types.SimpleNamespace(pid=123))
        self.start_client, self.tcp, self.save = Mock(), Mock(), Mock()
        self.cleanup = Mock(side_effect=self.clean)
        self.instances.append(self)

    def update(self, **changes):
        self.state.update(changes)

    def clean(self):
        self.result["processes"] = [{"name": name, "exit_code": process.returncode}
                                    for name, process in self.processes]
        return True

    def ready(self):
        return True

    def wait(self, predicate, *args, **kwargs):
        return predicate()

    def event_list(self, kind):
        return [{"contract": True, "user_agent": USER_AGENT}]

    def check(self, name, condition):
        self.result["checks"].append({"name": name, "status": "passed" if condition else "failed"})
        if not condition:
            raise Failure(name)


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        FakeFixture.instances = []

    @staticmethod
    def measured(reader, result, operation):
        result.update(status="passed", resources={"cpu_seconds": 1})
        operation(result)

    @staticmethod
    def transfer(fixture, name, chunk_bytes, result, size, half_close_after_send):
        result["completed_bidirectional_payload_bytes"] = 2 * size

    def test_each_scenario_sets_exact_rate_starts_selected_profile_and_cleans(self):
        workload = {"profile": "host", "node_speedlimit": 64,
                    "chunk_bytes": 1024, "bytes_each_direction": overhead.TOTAL_BYTES}
        with tempfile.TemporaryDirectory() as directory, \
                patch.object(overhead, "Fixture", FakeFixture), \
                patch.object(overhead, "ProcessReader", return_value=types.SimpleNamespace(starttime=30)), \
                patch.object(overhead, "measured", side_effect=self.measured), \
                patch.object(overhead, "transfer", side_effect=self.transfer) as transfer:
            for index in range(2):
                result = overhead.run_scenario(Path("old"), Path("mihomo"), Path(directory) / str(index), workload)
                self.assertEqual(result["status"], "passed")
                self.assertEqual(result["tcp_overhead"]["configured_rate_bytes_per_second"], 8388608)
        self.assertEqual(len(FakeFixture.instances), 2)
        for fixture in FakeFixture.instances:
            self.assertEqual(fixture.state["node"], {"node_speedlimit": 64, "traffic_rate": 1,
                                                    "mu_only": 0, "sort": 0})
            fixture.start_client.assert_called_once_with("host", fixture.rows[0], fixture.rows[2],
                                                         require_running=True)
            fixture.cleanup.assert_called_once()
            fixture.save.assert_called_once()
        self.assertEqual(transfer.call_count, 2)

    def test_interruption_keeps_failed_result_and_runs_cleanup_before_propagating(self):
        with tempfile.TemporaryDirectory() as directory, \
                patch.object(overhead, "Fixture", FakeFixture), \
                patch.object(overhead, "ProcessReader"), \
                patch.object(overhead, "measured", side_effect=InterruptedError()):
            with self.assertRaises(InterruptedError):
                overhead.run_scenario(Path("old"), Path("mihomo"), Path(directory) / "case",
                                      overhead.workloads()[0])
        fixture = FakeFixture.instances[0]
        self.assertEqual(fixture.result["status"], "failed")
        fixture.cleanup.assert_called_once()
        fixture.save.assert_called_once()


if __name__ == "__main__":
    unittest.main()
