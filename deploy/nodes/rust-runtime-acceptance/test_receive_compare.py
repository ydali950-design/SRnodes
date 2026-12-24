"""Pure parsing/mocks only; actual interoperability is a separate remote run."""
import copy
import json
from pathlib import Path
import subprocess
import time
import types
import unittest
from unittest.mock import Mock, patch

from diagnose import Flow
from receive_compare import (MAX_WIRE, chunk_sizes, compare_attempts, run_receiver, validate_result)
from reference_receive import ReferenceFailure, receive, validate_request
from run import Failure
from test_diagnose import records


def accepted(wire_bytes=210000):
    return {"status": "accepted", "reason": None, "failure_kind": "none", "wire_bytes": wire_bytes,
            "submitted_bytes": wire_bytes, "returned_plaintext_bytes": 188423,
            "matching_plaintext_bytes": 188423, "payload_bytes_verified": 188416,
            "first_difference": None, "first_missing": None, "input_finished": True}


class ReceiveComparisonTests(unittest.TestCase):
    def test_chunk_plans_cover_full_large_input_without_old_driver_limit(self):
        for size in (188423, 210000, MAX_WIRE):
            for style in ("bounded", "fragmented"):
                sizes = chunk_sizes(size, style)
                self.assertEqual(sum(sizes), size)
                self.assertTrue(all(0 < value <= 65536 for value in sizes))
                self.assertLessEqual(len(sizes), 4096)
                self.assertEqual(sizes, chunk_sizes(size, style))
        self.assertEqual(chunk_sizes(210000, "fragmented")[:4], [4096, 1, 7, 31])

    def test_chunk_plan_rejects_invalid_limits(self):
        for size in (0, -1, True, MAX_WIRE + 1):
            with self.assertRaises(Failure):
                chunk_sizes(size, "bounded")
        with self.assertRaises(Failure):
            chunk_sizes(1, "private-secret")

    def test_request_accepts_large_wire_and_requires_exact_shape(self):
        request = {"password": "a" * 48, "port": 10001, "target_port": 10002,
                   "unix_seconds": 1700000000, "wire_hex": "ab" * 210000,
                   "chunks": chunk_sizes(210000, "fragmented")}
        self.assertEqual(len(validate_request(request)), 210000)
        for field, value in (("port", True), ("password", "private-secret"), ("wire_hex", "AA"),
                             ("chunks", [210000]), ("unix_seconds", 0), ("extra", "private-secret")):
            invalid = dict(request)
            invalid[field] = value
            with self.assertRaises(ReferenceFailure) as error:
                validate_request(invalid)
            self.assertNotIn("private-secret", str(error.exception))

    def test_unknown_worker_content_cannot_enter_result(self):
        result = accepted()
        for field, value in (("reason", "private-secret"), ("payload", "private-secret"),
                             ("first_difference", "private-secret"), ("wire_bytes", True)):
            invalid = dict(result)
            invalid[field] = value
            with self.assertRaises(Failure) as error:
                validate_result(invalid, 210000, set())
            self.assertNotIn("private-secret", str(error.exception))

    def test_acceptance_requires_full_expected_plaintext_and_finished_input(self):
        self.assertEqual(validate_result(accepted(), 210000, set())["status"], "accepted")
        for field, value in (("input_finished", False), ("payload_bytes_verified", 20296),
                             ("first_missing", 20296), ("first_difference", 0),
                             ("matching_plaintext_bytes", 188422)):
            invalid = accepted()
            invalid[field] = value
            with self.assertRaises(Failure):
                validate_result(invalid, 210000, set())

    def test_worker_uses_stdin_and_reports_timeout_without_input(self):
        request = {"wire_hex": "00" * 210000, "password": "private-secret"}
        response = types.SimpleNamespace(returncode=0, stdout=json.dumps(accepted()).encode())
        with patch("receive_compare.subprocess.run", return_value=response) as runner:
            self.assertEqual(run_receiver(["receiver"], request, time.monotonic() + 2, set())["status"], "accepted")
        self.assertEqual(runner.call_args.args[0], ["receiver"])
        self.assertIn(b"private-secret", runner.call_args.kwargs["input"])
        with patch("receive_compare.subprocess.run", side_effect=subprocess.TimeoutExpired(["receiver"], 1)):
            with self.assertRaisesRegex(Failure, "^comparison_worker_timeout$"):
                run_receiver(["receiver"], request, time.monotonic() + 2, set())

    def test_valid_flow_retained_only_in_memory_and_not_in_summary(self):
        flow = Flow(0, (), 100)
        flow.add(101, 16, records())
        flow.add(101 + len(records()), 17, b"")
        retained = {}
        summary = flow.summary(retained)
        self.assertEqual(retained[0], records())
        self.assertEqual(flow.segments, [])
        self.assertNotIn("private", json.dumps(summary))
        broken = Flow(1, (), 100)
        broken.add(102, 16, records())
        broken.add(102 + len(records()), 17, b"")
        broken.summary(retained)
        self.assertNotIn(1, retained)

    def test_comparison_includes_outer_error_and_preserves_its_evidence(self):
        attempts = [{"attempt": 1, "profile": "chacha"},
                    {"attempt": 2, "profile": "aes256", "capture_attribution": "unique", "outcome": "echo_equal",
                     "flows": [1], "unix_seconds": 1700000000},
                    {"attempt": 6, "profile": "aes256", "capture_attribution": "unique", "outcome": "echo_equal",
                     "flows": [2], "unix_seconds": 1700000000}]
        fixture = types.SimpleNamespace(result={"attempts": attempts},
                                        rows=[{}, {"passwd": "a" * 48, "port": 10001}],
                                        targets={1102: {"tcp": 10002}})
        first_error = {"offset": 7495, "phase": "Application", "classification": "unexpected_record_type"}
        evidence = {"status": "complete", "flows": [
            {"flow": 1, "evidence_valid": True, "status": "record_boundaries_valid", "first_error": None},
            {"flow": 2, "evidence_valid": True, "status": "record_boundary_error", "first_error": first_error}]}
        before = copy.deepcopy(evidence)
        with patch("receive_compare.run_receiver", side_effect=lambda *args: copy.deepcopy(accepted())) as runner:
            result = compare_attempts(fixture, evidence, {1: bytearray(210000), 2: bytearray(210000)},
                                      Path("receiver"), Path("source"), set())
        self.assertEqual(runner.call_count, 8)
        self.assertEqual(result["compared_attempts"], 2)
        self.assertEqual(result["accepted_control_runs"], 2)
        self.assertEqual(result["outer_record_error_attempts"], 1)
        self.assertEqual(attempts[0]["receive_comparison"]["status"], "not_selected")
        self.assertEqual(attempts[2]["receive_comparison"]["outer_record_status"], "record_boundary_error")
        self.assertEqual(attempts[2]["receive_comparison"]["outer_record_first_error"], first_error)
        self.assertFalse(attempts[2]["receive_comparison"]["control_eligible"])
        self.assertEqual(evidence, before)
        for run in attempts[2]["receive_comparison"]["runs"]:
            self.assertEqual(run["relation"], "both_accept")
        self.assertNotIn("a" * 48, json.dumps(fixture.result))

    def test_online_failure_cannot_become_double_accept_control(self):
        attempt = {"attempt": 2, "profile": "aes256", "outcome": "eof",
                   "capture_attribution": "unique", "flows": [1], "unix_seconds": 1700000000}
        fixture = types.SimpleNamespace(result={"attempts": [attempt]},
                                        rows=[{}, {"passwd": "a" * 48, "port": 10001}],
                                        targets={1102: {"tcp": 10002}})
        evidence = {"status": "complete", "flows": [
            {"flow": 1, "evidence_valid": True, "status": "record_boundaries_valid", "first_error": None}]}
        with patch("receive_compare.run_receiver", side_effect=lambda *args: copy.deepcopy(accepted())):
            result = compare_attempts(fixture, evidence, {1: bytearray(210000)}, Path("receiver"), Path("source"), set())
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["reason"], "comparison_no_accepted_control")
        self.assertEqual(result["accepted_control_runs"], 0)
        self.assertEqual(result["accepted_controls_by_style"], {"bounded": 0, "fragmented": 0})
        self.assertFalse(attempt["receive_comparison"]["control_eligible"])

    def test_fixture_exception_is_not_protocol_rejection(self):
        result = {"status": "fixture_failed", "reason": "reference_fixture_failed", "failure_kind": "fixture_failed"}
        response = types.SimpleNamespace(returncode=2, stdout=json.dumps(result).encode())
        with patch("receive_compare.subprocess.run", return_value=response):
            self.assertEqual(run_receiver(["reference"], {"wire_hex": "00"}, time.monotonic() + 2, set()), result)
        invalid = dict(result, reason="private-secret")
        with self.assertRaises(Failure):
            validate_result(invalid, 1, set())

    def test_reference_control_and_unexpected_receive_exceptions_are_fixture_failures(self):
        request = {"password": "a" * 48, "port": 10001, "target_port": 10002,
                   "unix_seconds": 1700000000, "wire_hex": "00", "chunks": [1]}
        for control_failure in (False, True):
            obfs, auth = Mock(), Mock()
            obfs.handshake_status = 1
            auth.raw_trans = False
            if control_failure:
                obfs.server_decode.return_value = (b"", False, True)
                obfs.server_encode.side_effect = AttributeError("private-secret")
            else:
                obfs.server_decode.side_effect = AttributeError("private-secret")
            modules = (types.SimpleNamespace(create_auth_aes128_md5=lambda method: auth),
                       types.SimpleNamespace(tls_ticket_auth=lambda method: obfs),
                       lambda *args: (bytes(32), bytes(16)))
            with patch("reference_receive.crypto_library", return_value=object()), \
                    patch("reference_receive.load_reference", return_value=modules):
                result = receive(request, {})
            self.assertEqual(result["status"], "fixture_failed")
            self.assertEqual(result["failure_kind"], "fixture_failed")
            self.assertEqual(result["reason"], "reference_control_exception" if control_failure
                             else "reference_obfs_exception")
            self.assertNotIn("private-secret", json.dumps(result))

    def test_final_successful_worker_cannot_hide_total_deadline_overrun(self):
        attempt = {"attempt": 2, "profile": "aes256", "outcome": "echo_equal",
                   "capture_attribution": "unique", "flows": [1], "unix_seconds": 1700000000}
        fixture = types.SimpleNamespace(result={"attempts": [attempt]},
                                        rows=[{}, {"passwd": "a" * 48, "port": 10001}],
                                        targets={1102: {"tcp": 10002}})
        evidence = {"status": "complete", "flows": [
            {"flow": 1, "evidence_valid": True, "status": "record_boundaries_valid", "first_error": None}]}
        with patch("receive_compare.time.monotonic", side_effect=[100.0, 220.001]), \
                patch("receive_compare.run_receiver", side_effect=lambda *args: accepted()) as runner:
            with self.assertRaisesRegex(Failure, "^comparison_deadline$"):
                compare_attempts(fixture, evidence, {1: bytearray(210000)}, Path("receiver"), Path("source"), set())
        self.assertEqual(runner.call_count, 4)
        self.assertTrue(all(run["relation"] == "both_accept"
                            for run in attempt["receive_comparison"]["runs"]))

    def test_offline_rejection_of_online_success_is_counted_separately(self):
        attempt = {"attempt": 2, "profile": "aes256", "outcome": "echo_equal",
                   "capture_attribution": "unique", "flows": [1], "unix_seconds": 1700000000}
        fixture = types.SimpleNamespace(result={"attempts": [attempt]},
                                        rows=[{}, {"passwd": "a" * 48, "port": 10001}],
                                        targets={1102: {"tcp": 10002}})
        evidence = {"status": "complete", "flows": [
            {"flow": 1, "evidence_valid": True, "status": "record_boundaries_valid", "first_error": None}]}
        rejected = dict(accepted(), status="rejected", reason="reference_input_incomplete",
                        failure_kind="input_incomplete", input_finished=False)
        with patch("receive_compare.run_receiver", side_effect=[accepted(), accepted(), accepted(), rejected]):
            result = compare_attempts(fixture, evidence, {1: bytearray(210000)}, Path("receiver"), Path("source"), set())
        self.assertEqual(result["online_success_offline_rejections"], 1)
        self.assertEqual(result["rejected_runs"], 1)
        self.assertEqual(result["status"], "failed")  # No fragmented double-pass control.
        run = attempt["receive_comparison"]["runs"][1]
        self.assertEqual(run["relation"], "rust_accept_reference_reject")
        self.assertEqual(run["reference"]["failure_kind"], "input_incomplete")


if __name__ == "__main__":
    unittest.main()
