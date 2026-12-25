"""Decision and cleanup tests; actual network evidence comes from the remote ABBA run."""
import copy
import hashlib
import types
import unittest
from unittest.mock import Mock, patch

from success_address_compare import (PHASES, ROUND_ORDER, SAMPLES, comparison_result,
                                     measure_sample)


def complete_rounds():
    rounds = []
    for number, label in enumerate(ROUND_ORDER):
        phases = {}
        for name in PHASES:
            samples = []
            for index in range(SAMPLES):
                blocked = name == "blocked_first" and (label == "baseline" or index == 0)
                samples.append({"index": index, "status": "passed", "evidence_valid": True,
                                "echo_ms": 251.0 if blocked else 1.0,
                                "new_blocked_syn_flows": int(blocked),
                                "payload_sha256": hashlib.sha256(
                                    f"{number}-{name}-{index}".encode()).hexdigest()})
            phases[name] = {"samples": samples, "wall_seconds": 5.0}
        names = ["runtime", "client-success-address-1"]
        rounds.append({"label": label, "result": {"status": "passed", "cleanup_completed": True,
                       "processes": [{"name": name, "exit_code": 0} for name in names],
                       "address_memory": {"phases": phases, "started_process_names": names}}})
    return rounds


class AddressComparisonTests(unittest.TestCase):
    def test_observed_syn_reduction_separates_first_and_following_distributions(self):
        result = comparison_result(complete_rounds())
        self.assertEqual(result["status"], "passed")
        for label in ("baseline", "updated"):
            first = result["metrics"][label]["blocked_first"]["first"]
            self.assertEqual((first["passed"], first["p50_ms"]), (2, 251.0))
        self.assertEqual(result["metrics"]["baseline"]["blocked_first"]["following"]["passed"], 22)
        self.assertEqual(result["metrics"]["updated"]["blocked_first"]["following"]["p50_ms"], 1.0)
        self.assertFalse(result["healthy_control_speedup_claimed"])
        self.assertFalse(result["packet_data_persisted"])

    def test_fast_echo_without_actual_initial_blackhole_is_failure(self):
        for number in range(4):
            rounds = complete_rounds()
            rounds[number]["result"]["address_memory"]["phases"]["blocked_first"]["samples"][0][
                "new_blocked_syn_flows"] = 0
            self.assertEqual(comparison_result(rounds)["status"], "failed")

    def test_lower_time_without_syn_reduction_cannot_pass(self):
        rounds = complete_rounds()
        rounds[1]["result"]["address_memory"]["phases"]["blocked_first"]["samples"][6][
            "new_blocked_syn_flows"] = 1
        self.assertEqual(comparison_result(rounds)["status"], "failed")

    def test_baseline_must_repeatedly_hit_the_fault(self):
        rounds = complete_rounds()
        rounds[0]["result"]["address_memory"]["phases"]["blocked_first"]["samples"][5][
            "new_blocked_syn_flows"] = 0
        self.assertEqual(comparison_result(rounds)["status"], "failed")

    def test_syn_reduction_without_latency_benefit_is_not_reported_as_success(self):
        rounds = complete_rounds()
        for item in rounds:
            if item["label"] == "updated":
                for sample in item["result"]["address_memory"]["phases"]["blocked_first"]["samples"][1:]:
                    sample["echo_ms"] = 251.0
        self.assertEqual(comparison_result(rounds)["status"], "failed")

    def test_failed_sample_is_preserved_and_cannot_be_dropped_into_a_pass(self):
        rounds = complete_rounds()
        sample = rounds[1]["result"]["address_memory"]["phases"]["blocked_first"]["samples"][3]
        sample.update(status="failed", evidence_valid=False, echo_ms=None)
        result = comparison_result(rounds)
        self.assertEqual(result["status"], "failed")
        following = result["metrics"]["updated"]["blocked_first"]["following"]
        self.assertEqual((following["attempted"], following["passed"], following["failed"]), (22, 21, 1))
        self.assertIs(result["rounds"][1]["result"]["address_memory"]["phases"]["blocked_first"][
            "samples"][3], sample)

    def test_window_expiry_missing_samples_cleanup_and_capture_failures_reject(self):
        original = complete_rounds()
        for field in ("window", "missing", "cleanup", "capture", "healthy_syn", "duplicate_payload"):
            rounds = copy.deepcopy(original)
            result = rounds[1]["result"]
            phases = result["address_memory"]["phases"]
            if field == "window":
                phases["blocked_first"]["wall_seconds"] = 30.0
            elif field == "missing":
                phases["blocked_first"]["samples"].pop()
            elif field == "cleanup":
                result["cleanup_completed"] = False
            elif field == "capture":
                phases["blocked_first"]["samples"][5]["evidence_valid"] = False
            elif field == "healthy_syn":
                phases["healthy_control"]["samples"][1]["new_blocked_syn_flows"] = 1
            else:
                phases["blocked_first"]["samples"][1]["payload_sha256"] = phases[
                    "blocked_first"]["samples"][0]["payload_sha256"]
            with self.subTest(field=field):
                self.assertEqual(comparison_result(rounds)["status"], "failed")

    def test_partial_or_interrupted_abba_fails(self):
        rounds = complete_rounds()
        self.assertEqual(comparison_result(rounds[:3])["status"], "failed")
        self.assertEqual(comparison_result(rounds, interrupted=True)["status"], "failed")
        self.assertEqual(comparison_result([])["status"], "failed")

    def test_cleanup_true_cannot_hide_nonzero_missing_or_unreaped_process_exit(self):
        for name in ("runtime", "client-success-address-1"):
            for code in (1, -15, None):
                rounds = complete_rounds()
                result = rounds[1]["result"]
                for process in result["processes"]:
                    if process["name"] == name:
                        process["exit_code"] = code
                with self.subTest(name=name, code=code):
                    self.assertTrue(result["cleanup_completed"])
                    self.assertEqual(result["status"], "passed")
                    self.assertEqual(comparison_result(rounds)["status"], "failed")
        rounds = complete_rounds()
        rounds[1]["result"]["processes"].pop()
        self.assertEqual(comparison_result(rounds)["status"], "failed")

    def test_healthy_control_is_measured_without_inventing_a_speedup_gate(self):
        rounds = complete_rounds()
        for item in rounds:
            if item["label"] == "updated":
                for sample in item["result"]["address_memory"]["phases"]["healthy_control"]["samples"]:
                    sample["echo_ms"] = 9.0
        result = comparison_result(rounds)
        self.assertEqual(result["status"], "passed")
        self.assertEqual(result["metrics"]["updated"]["healthy_control"]["following"]["p50_ms"], 9.0)
        self.assertFalse(result["healthy_control_speedup_claimed"])

    def test_retransmitted_flow_is_not_counted_as_a_new_attempt_and_capture_is_closed(self):
        old_flow = (b"\x7f\0\0\1", 12345, 67890)
        capture = types.SimpleNamespace(seen={old_flow}, kernel_drops=0, close=Mock(return_value=True))
        phase = {"name": "blocked_first", "samples": []}
        fixture = types.SimpleNamespace(client_info={"success-address": {"uid": 1101}},
                                        mark=Mock(return_value=5), save=Mock())
        payload_size = {}

        def echo(unused_fixture, client, domain, payload, timeout):
            payload_size["bytes"] = len(payload)
            return 1.0

        def events(kind, marker):
            self.assertEqual(marker, 5)
            return {"target_accept": [{"user_id": 1101}],
                    "target_received": [{"user_id": 1101, "transport": "tcp", "bytes": payload_size["bytes"]}],
                    "dns_query": [{"qtype": 1, "recognized": True, "response_sent": True,
                                   "resolver": "controlled", "test": "blocked_first"}]}[kind]

        fixture.event_list = events
        with patch("success_address_compare.SynCapture", return_value=capture), \
                patch("success_address_compare.domain_echo", side_effect=echo):
            sample = measure_sample(fixture, phase, "private.fixture.test", 1, 1, {old_flow}, set())
        self.assertEqual(sample["status"], "passed")
        self.assertEqual(sample["new_blocked_syn_flows"], 0)
        self.assertEqual(sample["previously_seen_blocked_syn_flows"], 1)
        capture.close.assert_called_once_with()
        self.assertNotIn("private.fixture.test", repr(sample))

    def test_interruption_closes_capture_and_remains_a_failed_sample(self):
        capture = types.SimpleNamespace(seen=set(), kernel_drops=0, close=Mock(return_value=True))
        phase = {"name": "blocked_first", "samples": []}
        fixture = types.SimpleNamespace(client_info={"success-address": {"uid": 1101}},
                                        mark=Mock(return_value=0), save=Mock(),
                                        event_list=Mock(return_value=[]))
        with patch("success_address_compare.SynCapture", return_value=capture), \
                patch("success_address_compare.domain_echo", side_effect=InterruptedError()):
            with self.assertRaises(InterruptedError):
                measure_sample(fixture, phase, "private.fixture.test", 0, 1, set(), set())
        capture.close.assert_called_once_with()
        self.assertEqual(phase["samples"][0]["status"], "failed")


if __name__ == "__main__":
    unittest.main()
