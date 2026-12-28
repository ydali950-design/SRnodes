"""Parsing/private-marker checks; no application, process, or network is started here."""
import json
import os
from pathlib import Path
import shlex
import tempfile
import unittest
from unittest.mock import patch

from run import Failure, MIHOMO_RUNNING_MARKER, mihomo_post_up_command, mihomo_running_marker
from sequential_fallback import product_connect_evidence, product_send_evidence, udp_client_response


class MihomoRunningBarrier(unittest.TestCase):
    def test_post_up_shell_retains_one_literal_path(self):
        for path in ("/private/running.marker", "/private/a b/'quote'/$()/`cmd`/running.marker",
                     "/private/line\nbreak/running.marker"):
            with self.subTest(path=path):
                self.assertEqual(shlex.split(mihomo_post_up_command(path)),
                                 ["printf", "%s\\n", "srnodes-mihomo-running-v1", ">", path])

    def test_only_complete_marker_is_ready_and_descriptor_position_is_unchanged(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "running.marker"
            fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                for data in (b"", MIHOMO_RUNNING_MARKER[:-1], MIHOMO_RUNNING_MARKER + b"x",
                             b"wrong\n", MIHOMO_RUNNING_MARKER):
                    os.ftruncate(fd, 0)
                    os.pwrite(fd, data, 0)
                    os.lseek(fd, 1, os.SEEK_SET)
                    self.assertEqual(mihomo_running_marker(fd, path), data == MIHOMO_RUNNING_MARKER)
                    self.assertEqual(os.lseek(fd, 0, os.SEEK_CUR), 1)
            finally:
                os.close(fd)

    def test_replacement_symlink_and_public_mode_cannot_establish_readiness(self):
        for replacement in ("regular", "symlink", "permissions"):
            with self.subTest(replacement=replacement), tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / "running.marker"
                fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
                try:
                    os.write(fd, MIHOMO_RUNNING_MARKER)
                    if replacement == "permissions":
                        path.chmod(0o644)
                    else:
                        original = Path(folder) / "original.marker"
                        path.rename(original)
                        if replacement == "symlink":
                            path.symlink_to(original)
                        else:
                            path.write_bytes(MIHOMO_RUNNING_MARKER)
                            path.chmod(0o600)
                    with self.assertRaises(Failure):
                        mihomo_running_marker(fd, path)
                finally:
                    os.close(fd)


class ProductTraceParsing(unittest.TestCase):
    # Synthetic values in the exact sendto layouts observed with strace 6.13.
    # These strings exercise a parser; they are not real product fault evidence.
    first = ('13    1798412858.704238 sendto(3, ""..., 20, 0, '
             '{sa_family=AF_INET6, sin6_port=htons(40715), sin6_flowinfo=htonl(0), '
             'inet_pton(AF_INET6, "2001:db8::19", &sin6_addr), sin6_scope_id=0}, 28) '
             '= -1 ENETUNREACH (Network is unreachable)')
    second = ('5     1798412858.705238 sendto(4, ""..., 20, 0, '
              '{sa_family=AF_INET, sin_port=htons(40715), '
              'sin_addr=inet_addr("127.0.0.1")}, 16) = 20')
    third = ('5     1798412858.706238 sendto(4, ""..., 14, 0, '
             '{sa_family=AF_INET, sin_port=htons(40715), '
             'sin_addr=inet_addr("127.0.0.1")}, 16) = 14')

    def parse(self, lines):
        return product_send_evidence("\n".join(lines), 40715, 20, 14)

    def test_exact_sequence_accepts_and_does_not_export_addresses_or_descriptors(self):
        result = self.parse([self.first, self.second, self.third])
        self.assertEqual(result["status"], "passed")
        self.assertEqual(result["events"], [
            {"family": 6, "length": 20, "result": "ENETUNREACH"},
            {"family": 4, "length": 20, "result": 20},
            {"family": 4, "length": 14, "result": 14}])
        self.assertNotIn("2001:db8", repr(result))
        self.assertNotIn("127.0.0.1", repr(result))
        self.assertNotIn("40715", repr(result))

    def test_observed_rust_msg_nosignal_forms_are_recognized(self):
        # Two actual Rust first-send trace layouts. The third send below is a
        # synthetic parsing fixture, not a claim of release-runtime evidence.
        first = ('282   1798415167.148331 sendto(10, ""..., 12, MSG_NOSIGNAL, '
                 '{sa_family=AF_INET6, sin6_port=htons(45761), sin6_flowinfo=htonl(0), '
                 'inet_pton(AF_INET6, "fe80::1", &sin6_addr), sin6_scope_id=0}, 28) '
                 '= -1 ENETUNREACH (Network is unreachable)')
        second = ('282   1798415167.148579 sendto(10, ""..., 12, MSG_NOSIGNAL, '
                  '{sa_family=AF_INET, sin_port=htons(45761), '
                  'sin_addr=inet_addr("127.0.0.1")}, 16) = 12')
        third = second.replace("1798415167.148579", "1798415167.149579").replace('""..., 12,', '""..., 14,')
        third = third[:-2] + "14"
        with patch("sequential_fallback.NO_ROUTE", "fe80::1"):
            partial = product_send_evidence("\n".join((first, second)), 45761, 12, 14)
            self.assertEqual(partial["status"], "failed")
            self.assertEqual(partial["events"], [{"family": 6, "length": 12, "result": "ENETUNREACH"},
                                                 {"family": 4, "length": 12, "result": 12}])
            self.assertEqual(product_send_evidence("\n".join((first, second, third)), 45761, 12, 14)
                             ["status"], "passed")

    def test_unobserved_send_flags_do_not_establish_product_evidence(self):
        changed = self.first.replace(", 0, {", ", MSG_DONTWAIT, {")
        self.assertEqual(self.parse([changed, self.second, self.third])["status"], "not_covered")

    def test_missing_preferred_error_is_failure(self):
        self.assertEqual(self.parse([self.second, self.third])["status"], "failed")

    def test_replayed_first_packet_is_failure(self):
        self.assertEqual(self.parse([self.first, self.second, self.second, self.third])["status"], "failed")

    def test_partial_write_is_failure(self):
        self.assertEqual(self.parse([self.first, self.second[:-2] + "19", self.third])["status"], "failed")

    def test_wrong_order_is_failure(self):
        self.assertEqual(self.parse([self.second, self.first, self.third])["status"], "failed")

    def test_unknown_target_sendmsg_does_not_establish_evidence(self):
        self.assertEqual(self.parse([self.first.replace("sendto(", "sendmsg("), self.second,
                                     self.third])["status"], "not_covered")

    def test_split_syscall_does_not_establish_evidence(self):
        self.assertEqual(self.parse([self.first + " <unfinished ...>", self.second,
                                     self.third])["status"], "not_covered")

    def test_unknown_lines_cannot_hide_known_replay_length_or_order_failure(self):
        unknown = self.first.replace("sendto(", "sendmsg(")
        split = self.first + " <unfinished ...>"
        for extra in (unknown, split):
            for observed in ([self.first, self.second, self.second, self.third],
                             [self.first, self.second[:-2] + "19", self.third],
                             [self.second, self.first, self.third]):
                with self.subTest(extra=extra, observed=observed):
                    self.assertEqual(self.parse([extra, *observed])["status"], "failed")

    def test_known_wrong_length_cannot_hide_behind_unknown_line(self):
        wrong = self.first.replace('""..., 20,', '""..., 21,')
        result = self.parse([wrong, self.second, self.third,
                             self.first.replace("sendto(", "sendmsg(")])
        self.assertEqual(result["status"], "failed")

    def test_complete_sequence_with_unknown_additional_target_event_is_not_covered(self):
        result = self.parse([self.first, self.second, self.third,
                             self.first.replace("sendto(", "sendmsg(")])
        self.assertEqual(result["status"], "not_covered")

    def test_known_backwards_timestamp_cannot_hide_behind_unknown_line(self):
        later_first = self.first.replace("1798412858.704238", "1798412858.707238")
        result = self.parse([later_first, self.second, self.third,
                             self.first + " <unfinished ...>"])
        self.assertEqual(result["status"], "failed")

    def test_unrelated_target_is_not_counted(self):
        self.assertEqual(self.parse([line.replace("40715", "40716")
                                     for line in (self.first, self.second, self.third)])["status"], "not_covered")


class ProductConnectTraceParsing(unittest.TestCase):
    # Layouts verified from the actual runtime's strace 6.13 blackhole trace.
    # Synthetic values below test only parsing, never stand in for runtime proof.
    first = ('1663  1798413806.454557 connect(21, {sa_family=AF_INET, '
             'sin_port=htons(40715), sin_addr=inet_addr("127.0.0.2")}, 16) '
             '= -1 EINPROGRESS (Operation now in progress)')
    close = '1663  1798413809.456029 close(21)       = 0'
    second = ('1663  1798413809.456899 connect(21, {sa_family=AF_INET6, '
              'sin6_port=htons(40715), sin6_flowinfo=htonl(0), '
              'inet_pton(AF_INET6, "::1", &sin6_addr), sin6_scope_id=0}, 28) '
              '= -1 EINPROGRESS (Operation now in progress)')

    def parse(self, lines):
        return product_connect_evidence("\n".join(lines), 40715)

    def test_serial_reused_descriptor_is_accepted_without_exporting_identifiers(self):
        result = self.parse([self.first, self.close, self.second])
        self.assertEqual(result["status"], "passed")
        self.assertTrue(result["preferred_closed_before_fallback"])
        for value in ("40715", "127.0.0.2", "::1", "1663", "1798413806"):
            self.assertNotIn(value, repr(result))

    def test_unrelated_api_connect_and_prior_close_do_not_change_proof(self):
        prior = self.close.replace("1798413809.456029", "1798413806.454401")
        api = self.first.replace("40715", "45073").replace("connect(21,", "connect(22,")
        result = self.parse([prior, self.first, api, self.close, self.second])
        self.assertEqual(result["status"], "passed")

    def test_racing_fallback_before_preferred_close_is_failure(self):
        raced = self.second.replace("1798413809.456899", "1798413806.754557").replace("connect(21,", "connect(25,")
        result = self.parse([self.first, raced, self.close])
        self.assertEqual(result["status"], "failed")
        self.assertFalse(result["preferred_closed_before_fallback"])

    def test_known_race_cannot_hide_behind_unknown_connect(self):
        raced = self.second.replace("1798413809.456899", "1798413806.754557").replace("connect(21,", "connect(25,")
        unknown = self.first.replace("EINPROGRESS", "EALREADY")
        self.assertEqual(self.parse([self.first, unknown, raced, self.close])["status"], "failed")

    def test_known_race_cannot_hide_behind_unrelated_split_syscall(self):
        raced = self.second.replace("1798413809.456899", "1798413806.754557").replace("connect(21,", "connect(25,")
        split = ProductTraceParsing.second + " <unfinished ...>"
        self.assertEqual(self.parse([self.first, split, raced, self.close])["status"], "failed")

    def test_wrong_descriptor_unknown_close_cannot_hide_race(self):
        split = self.close.replace("close(21)", "close(22)") + " <unfinished ...>"
        self.assertEqual(self.parse([self.first, split, self.second, self.close])["status"], "failed")

    def test_prior_close_cannot_stand_in_for_closing_actual_attempt(self):
        prior = self.close.replace("1798413809.456029", "1798413806.454401")
        self.assertEqual(self.parse([prior, self.first, self.second])["status"], "failed")

    def test_wrong_descriptor_close_does_not_establish_serial_order(self):
        self.assertEqual(self.parse([self.first, self.close.replace("close(21)", "close(22)"),
                                     self.second])["status"], "failed")

    def test_duplicate_connect_cannot_hide_behind_unknown_trace_line(self):
        unknown = self.first + " <unfinished ...>"
        self.assertEqual(self.parse([self.first, self.first, unknown, self.close,
                                     self.second])["status"], "failed")

    def test_reversed_family_cannot_hide_behind_unknown_trace_line(self):
        self.assertEqual(self.parse([self.second, self.first, self.first + " <unfinished ...>"])
                         ["status"], "failed")

    def test_split_close_cannot_establish_serial_evidence(self):
        self.assertEqual(self.parse([self.first, self.close + " <unfinished ...>",
                                     self.second])["status"], "not_covered")

    def test_unknown_close_result_cannot_establish_serial_evidence(self):
        self.assertEqual(self.parse([self.first, self.close.replace("= 0", "= -1 EINTR (Interrupted system call)"),
                                     self.second])["status"], "not_covered")


class UdpClientResponseParsing(unittest.TestCase):
    def encode(self, response):
        return json.dumps(response, separators=(",", ":")).encode() + b"\n"

    def test_exact_ready_sent_and_timeout_statuses(self):
        for status in ("ready", "sent", "timeout"):
            response = {"status": status}
            self.assertEqual(udp_client_response(self.encode(response)), response)

    def test_ipv4_ipv6_empty_and_bounded_payload_are_preserved(self):
        for family in (4, 6):
            for payload in (b"", b"exact", b"x" * 4096):
                response = {"status": "received", "family": family, "port": 40715, "payload_hex": payload.hex()}
                self.assertEqual(udp_client_response(self.encode(response)), response)

    def test_error_reason_is_a_fixed_allowlisted_category(self):
        response = {"status": "error", "reason": "invalid_reply"}
        self.assertEqual(udp_client_response(self.encode(response)), response)
        for reason in ("raw credential value", "fixture-secret", "INVALID_REPLY", "", None, {}):
            with self.assertRaises(Failure):
                udp_client_response(self.encode({"status": "error", "reason": reason}))

    def test_unknown_missing_and_duplicate_fields_are_rejected(self):
        invalid = [b'{"status":"ready","status":"sent"}\n',
                   b'{"status":"ready","\\u0073tatus":"ready"}\n']
        invalid += [self.encode(response) for response in ([], {}, {"status": "Ready"},
                    {"status": "sent", "extra": "value"}, {"status": "received", "family": 4},
                    {"status": "error", "reason": "invalid_reply", "extra": "value"})]
        for line in invalid:
            with self.assertRaises(Failure):
                udp_client_response(line)

    def test_wrong_address_types_and_ranges_are_rejected(self):
        response = {"status": "received", "family": 4, "port": 40715, "payload_hex": ""}
        for key, value in (("family", True), ("family", 4.0), ("family", 5), ("family", "4"),
                           ("port", 0), ("port", 65536), ("port", False), ("port", "40715")):
            with self.assertRaises(Failure):
                udp_client_response(self.encode({**response, key: value}))

    def test_invalid_or_oversized_payload_hex_is_rejected(self):
        response = {"status": "received", "family": 6, "port": 40715, "payload_hex": ""}
        for value in ("0", "gg", "aA", "00 00", "é", "00" * 4097, None, 0):
            with self.assertRaises(Failure):
                udp_client_response(self.encode({**response, "payload_hex": value}))

    def test_eof_partial_multiple_and_oversized_lines_are_rejected(self):
        valid = b'{"status":"ready"}\n'
        for line in (b"", valid[:-1], valid + valid, b"x" * 16384 + b"\n", b"\xff\n"):
            with self.assertRaises(Failure):
                udp_client_response(line)


if __name__ == "__main__":
    unittest.main()
