"""Fixture contracts only; run on the isolated remote test environment."""
import contextlib
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from run import AUTH_PROTOCOLS, Failure, Fixture, parse_arguments


class AuthProtocolTests(unittest.TestCase):
    @contextlib.contextmanager
    def fixture(self, **options):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary, client, output = root / "runtime", root / "client", root / "output"
            binary.write_bytes(b"fixture-runtime-file-not-an-executable")
            client.write_bytes(b"fixture-client-file-not-an-executable")
            output.mkdir(mode=0o700)
            yield Fixture(binary, client, output, **options)

    def test_existing_three_argument_fixture_retains_md5(self):
        with self.fixture() as fixture:
            row = fixture.row(1101, 30001, "chacha20-ietf")
            self.assertEqual(row["protocol"], "auth_aes128_md5")
            self.assertEqual(fixture.profile(row)["protocol"], "auth_aes128_md5")
            result = json.loads((fixture.output / "result.json").read_text())
            self.assertEqual(result["protocol"], "auth_aes128_md5")

    def test_selected_protocol_reaches_rows_profiles_and_persisted_result(self):
        for protocol in AUTH_PROTOCOLS:
            with self.subTest(protocol=protocol), self.fixture(protocol=protocol) as fixture:
                logical = fixture.row(1101, 30001, "chacha20-ietf")
                self.assertEqual(logical["protocol"], protocol)
                self.assertEqual(fixture.profile(logical)["protocol"], protocol)
                for mode in (1, 2):
                    carrier = fixture.row(2101, 30002, "aes-256-cfb", mode)
                    profile = fixture.profile(logical, carrier)
                    self.assertEqual(carrier["protocol"], protocol)
                    self.assertEqual(profile["protocol"], protocol)
                    self.assertEqual(profile["cipher"], "aes-256-cfb")
                    self.assertEqual(profile["port"], 30002)
                    self.assertEqual(profile["protocol-param"],
                                     "1101:" + logical["passwd"])
                result = json.loads((fixture.output / "result.json").read_text())
                self.assertEqual(result["protocol"], protocol)

    def test_host_name_uses_logical_settings_when_carrier_protocol_differs(self):
        with self.fixture(protocol="auth_aes128_sha1") as fixture:
            logical = fixture.row(1101, 30001, "chacha20-ietf")
            carrier = fixture.row(2101, 30002, "aes-256-cfb", 1)
            carrier["protocol"] = "auth_aes128_md5"
            profile = fixture.profile(logical, carrier)
            digest_input = ("1101" + logical["passwd"] + "chacha20-ietf"
                            + "tls1.2_ticket_auth" + "auth_aes128_sha1")
            digest = hashlib.md5(digest_input.encode(), usedforsecurity=False).hexdigest()
            self.assertEqual(profile["obfs-param"], digest[:5] + "1101.fixture.test")
            self.assertEqual(profile["protocol"], "auth_aes128_md5")

    def test_programmatic_protocol_rejects_aliases_before_file_access(self):
        for protocol in ("AUTH_AES128_SHA1", "auth_aes128_sha1 ", " auth_aes128_md5",
                         "sha1", "auth_aes128_sha1_compatible", "", None):
            with self.subTest(protocol=protocol), self.assertRaisesRegex(
                    Failure, "^unsupported_auth_protocol$"):
                Fixture(None, None, None, protocol=protocol)

    def test_cli_defaults_and_exact_protocol_values(self):
        arguments = ["--binary", "/runtime", "--client", "/client", "--output", "/output"]
        self.assertEqual(parse_arguments(arguments).protocol, "auth_aes128_md5")
        for protocol in AUTH_PROTOCOLS:
            with self.subTest(protocol=protocol):
                parsed = parse_arguments(arguments + ["--protocol", protocol])
                self.assertEqual(parsed.protocol, protocol)
                self.assertEqual(parsed.binary, Path("/runtime"))
        for extra in (["--protocol", "AUTH_AES128_SHA1"],
                      ["--protocol", "auth_aes128_sha1 "],
                      ["--protocol", "sha1"], ["--protocol", ""],
                      ["--prot", "auth_aes128_sha1"], ["--protocol"]):
            with self.subTest(extra=extra), self.assertRaisesRegex(Failure, "^arguments$"):
                parse_arguments(arguments + extra)


if __name__ == "__main__":
    unittest.main()
