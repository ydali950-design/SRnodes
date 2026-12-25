"""Pure parser regression sources. Run only in the authorized test environment."""
import json
import struct
import unittest
from unittest.mock import Mock

from diagnose import (ARPHRD_LOOPBACK, Capture, ETH_P_IP, Failure, Flow, SEQ_MASK,
                      SOCKET_BUFFER_BYTES, SO_RCVBUFFORCE, annotate_runtime_errors,
                      attempt_count, attempt_interval, capture_budget_exceeded, classify_runtime_line, diagnostic_parser,
                      record_boundaries, sample_schedule, socket)


def records():
    # Synthetic framing only; these bodies are not authenticated TLS/SSR data.
    return (b"\x16\x03\x01\x00\x04" + b"abcd"
            + b"\x14\x03\x03\x00\x01\x01"
            + b"\x16\x03\x03\x00\x20" + b"x" * 32
            + b"\x17\x03\x03\x00\x07" + b"private")


def ipv4_tcp(source, destination, sequence, flags, payload=b"", acknowledgment=0):
    tcp = struct.pack("!HHIIBBHHH", source, destination, sequence, acknowledgment,
                      5 << 4, flags, 0, 0, 0)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp) + len(payload),
                     0, 0, 64, 6, 0, b"\x7f\0\0\1", b"\x7f\0\0\1")
    return ip + tcp + payload


def connection_summary(stage="handshake", outcome="failure", count=3, timed_count=2,
                       elapsed_ms_total=30, elapsed_ms_max=20, reason="transport_timed_out"):
    return (f"event=connection_summary stage={stage} outcome={outcome} count={count} "
            f"timed_count={timed_count} elapsed_ms_total={elapsed_ms_total} "
            f"elapsed_ms_max={elapsed_ms_max} reason={reason}\n").encode()


class BoundaryTests(unittest.TestCase):
    def test_fragmentation_duplicates_overlap_and_sequence_wrap(self):
        data, syn = records(), SEQ_MASK - 2
        flow = Flow(0, (b"loopback", 1, b"loopback", 2), syn)
        flow.syn_copies = 2
        for start, size in ((16, 24), (0, 19), (9, 17), (40, len(data) - 40), (0, 19)):
            flow.add((flow.base + start) & SEQ_MASK, 16, data[start:start + size])
        flow.add((flow.base + len(data)) & SEQ_MASK, 17, b"")
        result = flow.summary()
        self.assertEqual(result["status"], "record_boundaries_valid")
        self.assertEqual(len(result["records"]), 4)
        self.assertGreater(result["duplicate_bytes"], 0)
        self.assertEqual(result["sequence_gaps"], [])
        self.assertNotIn("private", json.dumps(result))

    def test_gap_is_invalid_capture_and_never_joined_as_a_record(self):
        data = records()
        flow = Flow(0, (), 100)
        flow.add(101, 16, data[:12])
        flow.add(116, 16, data[15:])
        flow.add(101 + len(data), 17, b"")
        result = flow.summary()
        self.assertEqual(result["status"], "capture_invalid")
        self.assertEqual(result["sequence_gaps"], [{"offset": 12, "length": 3}])
        self.assertEqual(result["first_error"]["classification"], "tcp_sequence_gap")

    def test_overlapping_conflict_invalidates_evidence(self):
        data = records()
        flow = Flow(0, (), 10)
        flow.add(11, 16, data)
        flow.add(12, 16, b"q")
        flow.add(11 + len(data), 17, b"")
        result = flow.summary()
        self.assertEqual(result["status"], "capture_invalid")
        self.assertEqual(result["first_error"],
                         {"offset": 1, "classification": "overlapping_bytes_conflict"})

    def test_unknown_header_values_are_never_serialized(self):
        valid, error = record_boundaries(records() + b"\xfe\x89\x9a\xab\xcd", True)
        self.assertEqual(len(valid), 4)
        self.assertEqual(error, {"offset": len(records()), "phase": "Application",
                                 "classification": "unexpected_record_type"})
        self.assertEqual(set(valid[-1]), {"offset", "phase", "type", "version", "length"})

    def test_missing_terminal_does_not_claim_complete_evidence(self):
        flow = Flow(0, (), 10)
        flow.add(11, 16, records())
        result = flow.summary()
        self.assertEqual(result["status"], "capture_invalid")
        self.assertIn("client_end_not_observed", result["capture_errors"])

    def test_packet_filter_and_syn_grouping(self):
        capture = Capture([9001])
        address = ("lo", ETH_P_IP, 0, ARPHRD_LOOPBACK, b"")
        capture.packet(ipv4_tcp(8000, 9002, 10, 2), address)
        self.assertEqual(capture.flows, [])
        for _ in range(2):
            capture.packet(ipv4_tcp(8000, 9001, 10, 2), address)
            capture.packet(ipv4_tcp(8000, 9001, 11, 16, records()), address)
        capture.packet(ipv4_tcp(8000, 9001, 11 + len(records()), 17), address)
        self.assertEqual(len(capture.flows), 1)
        self.assertEqual(capture.flows[0].summary()["status"], "record_boundaries_valid")
        capture.packet(ipv4_tcp(8001, 9001, 100, 16, b"unobserved-syn"), address)
        self.assertIn("missing_or_ambiguous_syn", capture.errors)

    def test_server_reset_without_client_fin_is_terminal_and_discards_server_payload(self):
        capture = Capture([9001])
        address = ("lo", ETH_P_IP, 0, ARPHRD_LOOPBACK, b"")
        capture.packet(ipv4_tcp(8000, 9001, 100, 2), address)
        capture.packet(ipv4_tcp(8000, 9001, 101, 16, records()), address)
        for _ in range(2):
            capture.packet(ipv4_tcp(9001, 8000, 200, 20, b"server-body-private",
                                   acknowledgment=101 + len(records())), address)
        self.assertEqual(capture.flows[0].segments, [(0, records())])
        result = capture.flows[0].summary()
        self.assertEqual(result["status"], "record_boundaries_valid")
        self.assertFalse(result["client_end_observed"])
        self.assertTrue(result["server_rst_observed"])
        self.assertTrue(result["connection_end_observed"])
        self.assertNotIn("server-body-private", json.dumps(result))

    def test_server_reset_without_ack_uses_only_unique_reverse_tuple(self):
        capture = Capture([9001])
        address = ("lo", ETH_P_IP, 0, ARPHRD_LOOPBACK, b"")
        capture.packet(ipv4_tcp(8000, 9001, 100, 2), address)
        capture.packet(ipv4_tcp(8000, 9001, 101, 16, records()), address)
        capture.packet(ipv4_tcp(9001, 8000, 200, 4), address)
        self.assertEqual(capture.flows[0].summary()["status"], "record_boundaries_valid")

    def test_server_fin_alone_does_not_end_client_direction(self):
        capture = Capture([9001])
        address = ("lo", ETH_P_IP, 0, ARPHRD_LOOPBACK, b"")
        capture.packet(ipv4_tcp(8000, 9001, 100, 2), address)
        capture.packet(ipv4_tcp(8000, 9001, 101, 16, records()), address)
        capture.packet(ipv4_tcp(9001, 8000, 200, 17, b"ignored-server-data",
                               acknowledgment=101 + len(records())), address)
        result = capture.flows[0].summary()
        self.assertEqual(result["status"], "capture_invalid")
        self.assertTrue(result["server_fin_observed"])
        self.assertFalse(result["connection_end_observed"])
        self.assertIn("client_end_not_observed", result["capture_errors"])

    def test_server_reset_does_not_hide_sequence_gap_or_acknowledged_missing_tail(self):
        for tail_missing in (False, True):
            capture = Capture([9001])
            address = ("lo", ETH_P_IP, 0, ARPHRD_LOOPBACK, b"")
            capture.packet(ipv4_tcp(8000, 9001, 100, 2), address)
            capture.packet(ipv4_tcp(8000, 9001, 101, 16, records()[:9]), address)
            if not tail_missing:
                capture.packet(ipv4_tcp(8000, 9001, 116, 16, records()[15:]), address)
            capture.packet(ipv4_tcp(9001, 8000, 200, 20,
                                   acknowledgment=101 + len(records())), address)
            result = capture.flows[0].summary()
            self.assertEqual(result["status"], "capture_invalid")
            self.assertEqual(result["first_error"]["classification"], "tcp_sequence_gap")

    def test_server_ack_of_observed_client_fin_is_not_a_missing_data_byte(self):
        capture = Capture([9001])
        address = ("lo", ETH_P_IP, 0, ARPHRD_LOOPBACK, b"")
        capture.packet(ipv4_tcp(8000, 9001, 100, 2), address)
        capture.packet(ipv4_tcp(8000, 9001, 101, 16, records()), address)
        capture.packet(ipv4_tcp(8000, 9001, 101 + len(records()), 17), address)
        capture.packet(ipv4_tcp(9001, 8000, 200, 17,
                               acknowledgment=102 + len(records())), address)
        result = capture.flows[0].summary()
        self.assertEqual(result["status"], "record_boundaries_valid")
        self.assertEqual(result["sequence_gaps"], [])

    def test_unknown_reverse_tuple_cannot_close_a_flow(self):
        capture = Capture([9001])
        address = ("lo", ETH_P_IP, 0, ARPHRD_LOOPBACK, b"")
        capture.packet(ipv4_tcp(8000, 9001, 100, 2), address)
        capture.packet(ipv4_tcp(9001, 8001, 200, 4), address)
        self.assertIn("server_end_without_unique_flow", capture.errors)
        self.assertFalse(capture.flows[0].server_rst_observed)

    def test_socket_buffer_force_is_verified_by_actual_readback(self):
        capture = Capture([9001])
        capture.socket = Mock()
        capture.socket.getsockopt.side_effect = [212992, SOCKET_BUFFER_BYTES * 2]
        capture.configure_buffer()
        capture.socket.setsockopt.assert_called_once_with(
            socket.SOL_SOCKET, SO_RCVBUFFORCE, SOCKET_BUFFER_BYTES)
        self.assertEqual(capture.receive_buffer["actual_bytes"], SOCKET_BUFFER_BYTES * 2)
        self.assertEqual(capture.receive_buffer["initial_actual_bytes"], 212992)

    def test_socket_buffer_denial_or_insufficient_readback_stops_capture(self):
        for denied in (False, True):
            capture = Capture([9001])
            capture.socket = Mock()
            capture.socket.getsockopt.side_effect = [212992, 212992]
            if denied:
                capture.socket.setsockopt.side_effect = PermissionError()
            with self.assertRaises(Failure):
                capture.configure_buffer()
            self.assertIn("capture_buffer_force_unavailable" if denied
                          else "capture_receive_buffer_insufficient", capture.errors)
            self.assertEqual(capture.receive_buffer["actual_bytes"], 212992)


class DiagnosticLogTests(unittest.TestCase):
    def test_attempt_count_strict_decimal_bounds(self):
        for text, expected in (("1", 1), ("40", 40), ("100", 100)):
            self.assertEqual(attempt_count(text), expected)
        for text in ("0", "101", "-1", "+1", "01", "1.0", "1e2", " 1", "1 ", "１", "", "secret"):
            with self.assertRaisesRegex(ValueError, "^attempt_count_invalid$"):
                attempt_count(text)

    def test_sampling_defaults_and_focused_aes_are_exact(self):
        base = ["--binary", "binary", "--client", "client", "--output", "output"]
        args = diagnostic_parser().parse_args(base)
        self.assertIsNone(args.profile)
        self.assertEqual(args.attempts, 40)
        self.assertEqual(args.attempt_interval_seconds, 0.0)
        self.assertEqual(sample_schedule(args.profile, args.attempts),
                         ("chacha", "aes256", "host", "protocol") * 10)
        args = diagnostic_parser().parse_args(base + ["--profile", "aes256", "--attempts", "100"])
        self.assertEqual(sample_schedule(args.profile, args.attempts), ("aes256",) * 100)
        self.assertEqual(sample_schedule(None, 3), ("chacha", "aes256", "host"))

    def test_invalid_profile_count_and_abbreviations_are_redacted(self):
        base = ["--binary", "binary", "--client", "client", "--output", "output"]
        for options in (["--profile", "private-secret"], ["--profile", "AES256"],
                        ["--attempts", "private-secret"], ["--attempts", "101"],
                        ["--attempt", "2"], ["--profil", "aes256"]):
            with self.assertRaisesRegex(Failure, "^arguments$"):
                diagnostic_parser().parse_args(base + options)

    def test_schedule_rejects_unvalidated_inputs(self):
        for profile, count in (("AES256", 40), ("chacha", 40), (None, True), (None, 0), ("aes256", 101)):
            with self.assertRaisesRegex(Failure, "^sample_selection_invalid$"):
                sample_schedule(profile, count)

    def test_capture_budget_abort_remains_explicitly_invalid(self):
        for code in ("capture_limit_exceeded", "receive_limit_exceeded", "flow_count_limit"):
            self.assertTrue(capture_budget_exceeded({"errors": [code], "flows": []}))
        self.assertTrue(capture_budget_exceeded({"errors": [], "flows": [{"capture_errors": ["flow_byte_limit"]}]}))
        self.assertFalse(capture_budget_exceeded({"errors": ["capture_start_failed"], "flows": []}))

    def test_interval_is_finite_and_bounded(self):
        for text, expected in (("0", 0), ("1.1", 1.1), ("5", 5), ("1e-2", 0.01)):
            self.assertEqual(attempt_interval(text), expected)
        for text in ("nan", "inf", "-inf", "-0.1", "5.0001", "1e999", "", "secret", "0" * 33):
            with self.assertRaisesRegex(ValueError, "^attempt_interval_invalid$"):
                attempt_interval(text)

    def test_exact_transport_and_nested_reasons(self):
        for reason in ("transport_io_UnexpectedEof", "runtime_session_input_truncated",
                       "runtime_session_obfs:obfs_record_invalid",
                       "runtime_session_auth:ssr_auth_verification_failed",
                       "runtime_session_cipher:ssr_cipher_block_invalid"):
            line = ("event=connection_failures stage=tcp_session count=2 reason=" + reason + "\n").encode()
            result = classify_runtime_line(line)
            self.assertEqual(result["classification"], "fixed_error")
            self.assertEqual(result["reason"], reason)
            self.assertEqual(result["reported_failure_count"], 2)

    def test_connection_summary_keeps_exact_stage_reason_and_timing(self):
        stages = ("tcp_accept", "tcp_capacity", "tcp_session", "tcp_setup", "proxy_header",
                  "handshake", "audit", "target_dns", "target_connect", "tcp_relay", "tcp_idle",
                  "udp_relay", "udp_idle")
        for stage in stages:
            result = classify_runtime_line(connection_summary(stage=stage))
            self.assertEqual(result, {
                "classification": "fixed_connection_summary", "event": "connection_summary",
                "stage": stage, "outcome": "failure", "reason": "transport_timed_out",
                "count": 3, "timed_count": 2, "elapsed_ms_total": 30, "elapsed_ms_max": 20,
                "count_scope": "per_stage_outcome_reason", "attribution": "aggregate_unattributed",
            })
        for reason in ("runtime_proxy_header_invalid", "runtime_proxy_header_too_large",
                       "runtime_proxy_header_unsupported", "runtime_proxy_header_io_failed"):
            result = classify_runtime_line(connection_summary(stage="proxy_header", reason=reason))
            self.assertEqual(result["reason"], reason)

    def test_connection_summary_distinguishes_empty_close_and_cancellation(self):
        for outcome, reason in (("closed", "transport_empty_input"),
                                ("cancelled", "transport_cancelled"),
                                ("cancelled", "runtime_operation_cancelled")):
            result = classify_runtime_line(connection_summary(outcome=outcome, reason=reason))
            self.assertEqual(result["outcome"], outcome)
            self.assertEqual(result["classification"], "fixed_connection_summary")
            self.assertNotIn("reported_failure_count", result)
            self.assertEqual(result["reason"], reason)

    def test_connection_summary_valid_numeric_limits_and_untimed_events(self):
        limit = (1 << 64) - 1
        for values in (
                {"timed_count": 0, "elapsed_ms_total": 0, "elapsed_ms_max": 0},
                {"timed_count": 2, "elapsed_ms_total": 0, "elapsed_ms_max": 0},
                {"count": limit, "timed_count": limit,
                 "elapsed_ms_total": limit * limit, "elapsed_ms_max": limit}):
            result = classify_runtime_line(connection_summary(**values))
            self.assertEqual(result["classification"], "fixed_connection_summary")
            for key, value in values.items():
                self.assertEqual(result[key], value)

    def test_connection_summary_rejects_inconsistent_and_out_of_range_totals(self):
        invalid = (
            {"count": 0}, {"count": 1 << 64}, {"count": "01"}, {"count": -1},
            {"timed_count": 4}, {"timed_count": 1 << 64}, {"timed_count": "00"},
            {"elapsed_ms_total": 1 << 128}, {"elapsed_ms_total": "030"},
            {"elapsed_ms_max": 1 << 64}, {"elapsed_ms_max": "020"},
            {"elapsed_ms_total": 19}, {"elapsed_ms_total": 41},
            {"elapsed_ms_max": 0}, {"timed_count": 0},
            {"timed_count": 0, "elapsed_ms_total": 0, "elapsed_ms_max": 1},
            {"count": (1 << 64) - 1, "timed_count": (1 << 64) - 1,
             "elapsed_ms_total": (1 << 128) - 1, "elapsed_ms_max": (1 << 64) - 1},
        )
        for values in invalid:
            result = classify_runtime_line(connection_summary(**values))
            self.assertEqual(result["classification"], "unrecognized_summary", values)
            self.assertNotIn("count", result)

    def test_connection_summary_overflow_has_no_fabricated_stage_timing(self):
        values = {"stage": "diagnostics", "reason": "connection_diagnostics_overflow",
                  "timed_count": 0, "elapsed_ms_total": 0, "elapsed_ms_max": 0}
        result = classify_runtime_line(connection_summary(**values))
        self.assertEqual(result["classification"], "fixed_connection_summary")
        self.assertEqual(result["count_scope"], "unclassified_overflow")
        for changes in ({"stage": "handshake"}, {"reason": "transport_timed_out"},
                        {"outcome": "cancelled"}, {"timed_count": 1}):
            result = classify_runtime_line(connection_summary(**(values | changes)))
            self.assertEqual(result["classification"], "unrecognized_summary")

    def test_connection_summary_unknown_content_and_mismatched_outcome_stay_redacted(self):
        unknown = {"classification": "unrecognized_summary", "event": "connection_summary",
                   "attribution": "aggregate_unattributed"}
        invalid = (
            {"stage": "private-secret"}, {"stage": "HANDSHAKE"},
            {"outcome": "private-secret"}, {"reason": "private-secret"},
            {"outcome": "closed"}, {"outcome": "cancelled"},
            {"reason": "transport_empty_input"}, {"reason": "transport_cancelled"},
            {"reason": "runtime_operation_cancelled"},
        )
        lines = [connection_summary(**values) for values in invalid]
        lines.extend((connection_summary()[:-1] + b" private-secret\n",
                      b"event=connection_summary " + b"private-secret" * 500 + b"\n"))
        for line in lines:
            result = classify_runtime_line(line)
            self.assertEqual(result, unknown)
            self.assertNotIn("private-secret", json.dumps(result))

    def test_connection_summaries_never_belong_to_attempt_output_windows(self):
        lines = [connection_summary(),
                 connection_summary(outcome="closed", reason="transport_empty_input"),
                 connection_summary(outcome="cancelled", reason="transport_cancelled"),
                 connection_summary(reason="private-secret")]
        logs = b"".join(lines)
        middle = len(lines[0]) + len(lines[1]) // 2
        attempts = [{"attempt": 1, "runtime_log_window": {"start": 0, "end": middle}},
                    {"attempt": 2, "runtime_log_window": {"start": middle, "end": len(logs)}}]
        result = annotate_runtime_errors(logs, attempts)
        self.assertEqual(result["status"], "complete")
        self.assertEqual(len(result["unattributed"]), 4)
        self.assertEqual(result["connection_summary_attribution"], "aggregate_unattributed")
        for event in result["unattributed"]:
            self.assertEqual(event["attribution"], "aggregate_unattributed")
        for attempt in attempts:
            self.assertEqual(attempt["runtime_errors"], [])
            self.assertEqual(attempt["runtime_fixed_reasons"], [])
            self.assertEqual(attempt["runtime_error_observation"], "none_observed")
        self.assertNotIn("private-secret", json.dumps(result))

    def test_legacy_failure_counts_keep_their_scope_next_to_new_summaries(self):
        legacy = b"event=connection_failures stage=tcp_session count=9 reason=transport_timed_out\n"
        logs = legacy + connection_summary()
        attempts = [{"attempt": 1, "runtime_log_window": {"start": 0, "end": len(logs)}}]
        result = annotate_runtime_errors(logs, attempts)
        self.assertEqual(result["reported_count_scope"], "accumulated_failures_not_per_reason")
        self.assertEqual(result["reported_count_scope_applies_to"], "connection_failures")
        self.assertEqual(attempts[0]["runtime_errors"][0]["reported_failure_count"], 9)
        self.assertEqual(len(attempts[0]["runtime_errors"]), 1)
        self.assertEqual(result["unattributed"][0]["count"], 3)
        self.assertEqual(result["unattributed"][0]["count_scope"], "per_stage_outcome_reason")

    def test_unfinished_connection_summary_remains_redacted_and_unattributed(self):
        logs = connection_summary(reason="private-secret")[:-1]
        attempts = [{"attempt": 1, "runtime_log_window": {"start": 0, "end": len(logs)}}]
        result = annotate_runtime_errors(logs, attempts)
        self.assertEqual(attempts[0]["runtime_errors"], [])
        self.assertEqual(result["unattributed"][0]["classification"], "incomplete_line")
        self.assertNotIn("private-secret", json.dumps(result))

    def test_daemon_error_keeps_exact_stage_and_fixed_code(self):
        result = classify_runtime_line(
            b"event=runtime_error stage=configuration_preserved reason=node_configuration_duplicate_identity\n")
        self.assertEqual(result["stage"], "configuration_preserved")
        self.assertEqual(result["reason"], "node_configuration_duplicate_identity")

    def test_unknown_reasons_stages_counts_and_suffixes_never_escape(self):
        lines = [
            b"event=connection_failures stage=tcp_session count=1 reason=private-secret\n",
            b"event=connection_failures stage=private-secret count=1 reason=transport_timed_out\n",
            b"event=connection_failures stage=tcp_session count=1 reason=transport_timed_out private-secret\n",
            b"event=connection_failures stage=tcp_session count=18446744073709551616 reason=transport_timed_out\n",
            b"event=connection_failures stage=tcp_session count=0 reason=transport_timed_out\n",
            b"event=connection_failures stage=tcp_session count=1 reason=transport_io_private-secret\n",
            b"event=runtime_error stage=node_status reason=api_http_status_private-secret\n",
            b"event=runtime_error " + b"private-secret" * 500 + b"\n",
        ]
        for line in lines:
            result = classify_runtime_line(line)
            self.assertEqual(result, {"classification": "unrecognized_error"})
            self.assertNotIn("private-secret", json.dumps(result))

    def test_attempt_windows_do_not_consume_errors_from_idle_gap(self):
        line = b"event=connection_failures stage=tcp_session count=1 reason=transport_io_UnexpectedEof\n"
        normal = b"event=fixture_normal\n"
        logs = normal + line * 4
        first = len(normal) + len(line)
        attempts = [
            {"attempt": 1, "runtime_log_window": {"start": first, "end": first + len(line)}},
            {"attempt": 2, "runtime_log_window": {"start": first + len(line) * 2, "end": len(logs)}},
        ]
        result = annotate_runtime_errors(logs, attempts)
        self.assertEqual(result["status"], "complete")
        self.assertEqual(result["other_complete_lines"], 1)
        self.assertEqual(len(result["unattributed"]), 2)
        self.assertEqual(result["unattributed"][0]["before_attempt"], 1)
        self.assertIsNone(result["unattributed"][0]["after_attempt"])
        self.assertEqual(result["unattributed"][1]["after_attempt"], 1)
        self.assertEqual(result["unattributed"][1]["before_attempt"], 2)
        for attempt in attempts:
            self.assertEqual(attempt["runtime_fixed_reasons"], ["transport_io_UnexpectedEof"])
            self.assertEqual(attempt["runtime_error_observation"], "fixed_errors_observed")
            self.assertEqual(len(attempt["runtime_errors"]), 1)

    def test_line_crossing_window_and_incomplete_tail_remain_unattributed(self):
        line = b"event=connection_failures stage=tcp_session count=1 reason=transport_timed_out\n"
        logs = line + b"event=runtime_error private-secret"
        attempts = [{"attempt": 1, "runtime_log_window": {"start": 4, "end": len(line) + 5}}]
        result = annotate_runtime_errors(logs, attempts)
        self.assertEqual(attempts[0]["runtime_error_observation"], "none_observed")
        self.assertEqual(len(result["unattributed"]), 2)
        self.assertEqual(result["unattributed"][1]["classification"], "incomplete_line")
        self.assertNotIn("private-secret", json.dumps(result))
        attempts = [{"attempt": 1, "runtime_log_window": {"start": 0, "end": len(logs)}}]
        result = annotate_runtime_errors(logs, attempts)
        self.assertEqual(len(attempts[0]["runtime_errors"]), 1)
        self.assertEqual(result["unattributed"][0]["classification"], "incomplete_line")

    def test_unknown_error_is_visible_without_raw_text(self):
        line = b"event=runtime_error stage=node_status reason=private-secret\n"
        attempts = [{"attempt": 1, "runtime_log_window": {"start": 0, "end": len(line)}}]
        result = annotate_runtime_errors(line, attempts)
        self.assertEqual(attempts[0]["runtime_fixed_reasons"], [])
        self.assertEqual(attempts[0]["runtime_error_observation"], "includes_unclassified_errors")
        self.assertEqual(result["unattributed"], [])
        self.assertNotIn("private-secret", json.dumps(attempts))

    def test_shrunk_or_overlapping_log_windows_are_invalid(self):
        for windows in (({"start": 0, "end": 2},),
                        ({"start": 0, "end": 1}, {"start": 0, "end": 1})):
            attempts = [{"attempt": number + 1, "runtime_log_window": window}
                        for number, window in enumerate(windows)]
            self.assertEqual(annotate_runtime_errors(b"\n", attempts)["status"],
                             "runtime_log_windows_invalid")


if __name__ == "__main__":
    unittest.main()
