"""Pure parsing checks; no application, process, or network is started here."""
import socket
import struct
import unittest

from run import Failure
from sequential_fallback import product_connect_evidence, product_send_evidence, udp_response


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


class SocksUdpParsing(unittest.TestCase):
    def test_ipv4_and_ipv6_with_exact_empty_payload(self):
        for kind, family, address, expected in [(1, socket.AF_INET, "127.0.0.1", 4),
                                                (4, socket.AF_INET6, "::1", 6)]:
            packet = b"\x00\x00\x00" + bytes((kind,)) + socket.inet_pton(family, address) + struct.pack("!H", 40715)
            self.assertEqual(udp_response(packet), (expected, 40715, b""))
            self.assertEqual(udp_response(packet + b"exact"), (expected, 40715, b"exact"))

    def test_fragment_or_truncated_address_fails(self):
        for packet in (b"\x00\x00\x01\x01\x7f\x00\x00\x01\x12\x34",
                       b"\x00\x00\x00\x04\x00", b"\x00\x00\x00\x03"):
            with self.assertRaises(Failure):
                udp_response(packet)


if __name__ == "__main__":
    unittest.main()
