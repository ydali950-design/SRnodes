"""Pure parsing checks; no application, process, or network is started here."""
import socket
import struct
import unittest

from run import Failure
from sequential_fallback import product_send_evidence, udp_response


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

    def test_unrelated_target_is_not_counted(self):
        self.assertEqual(self.parse([line.replace("40715", "40716")
                                     for line in (self.first, self.second, self.third)])["status"], "not_covered")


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
