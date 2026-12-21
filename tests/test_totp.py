import base64
import unittest

from pwvault import totp


def b32(raw: bytes) -> str:
    return base64.b32encode(raw).decode().rstrip("=")


SHA1_KEY = b"12345678901234567890"
SHA256_KEY = b"12345678901234567890123456789012"
SHA512_KEY = b"1234567890123456789012345678901234567890123456789012345678901234"

# RFC 6238 appendix B (8-digit codes).
RFC_VECTORS = [
    (59, "94287082", "46119246", "90693936"),
    (1111111109, "07081804", "68084774", "25091201"),
    (1111111111, "14050471", "67062674", "99943326"),
    (1234567890, "89005924", "91819424", "93441116"),
    (2000000000, "69279037", "90698825", "38618901"),
    (20000000000, "65353130", "77737706", "47863826"),
]


class TotpTest(unittest.TestCase):
    def test_rfc6238_vectors(self):
        for t, sha1, sha256, sha512 in RFC_VECTORS:
            for key, algorithm, expected in ((SHA1_KEY, "SHA1", sha1), (SHA256_KEY, "SHA256", sha256),
                                             (SHA512_KEY, "SHA512", sha512)):
                uri = f"otpauth://totp/Test?secret={b32(key)}&algorithm={algorithm}&digits=8"
                self.assertEqual(totp.code_at(totp.parse(uri), t), expected, (t, algorithm))

    def test_plain_key_variants(self):
        key = b32(SHA1_KEY)
        spaced = " ".join(key[i:i + 4] for i in range(0, len(key), 4)).lower()
        for text in (key, spaced, key + "====", f"  {key}  "):
            p = totp.parse(text)
            self.assertEqual(p.secret, SHA1_KEY)
            self.assertEqual((p.digits, p.period, p.algorithm), (6, 30, "SHA1"))
        self.assertEqual(totp.code_at(totp.parse(key), 59), "287082")

    def test_otpauth_label_and_issuer(self):
        p = totp.parse("otpauth://totp/GitHub:octo%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&period=60")
        self.assertEqual((p.issuer, p.account, p.period), ("GitHub", "octo@example.com", 60))
        p = totp.parse("otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP")
        self.assertEqual((p.issuer, p.account), ("", "alice"))

    def test_current_code_countdown(self):
        code, remaining, period = totp.current_code(b32(SHA1_KEY), now=59)
        self.assertEqual((code, remaining, period), ("287082", 1, 30))
        self.assertEqual(totp.current_code(b32(SHA1_KEY), now=60)[1], 30)

    def test_steam(self):
        p = totp.parse("steam://" + b32(SHA1_KEY))
        code = totp.code_at(p, 59)
        self.assertEqual(len(code), 5)
        self.assertTrue(all(c in totp.STEAM_ALPHABET for c in code))
        self.assertEqual(code, totp.code_at(totp.parse(f"otpauth://totp/S?secret={b32(SHA1_KEY)}&encoder=steam"), 59))

    def test_errors_are_friendly(self):
        for bad in ("", "hello world 1", "otpauth://hotp/x?secret=JBSWY3DP&counter=1", "otpauth://totp/x?digits=6",
                    "otpauth://totp/x?secret=JBSWY3DP&algorithm=MD5", "JBSWY3D!"):
            with self.assertRaises(totp.TotpError, msg=bad):
                totp.parse(bad)
        self.assertFalse(totp.is_valid("not a key 0189"))
        self.assertTrue(totp.is_valid("JBSWY3DPEHPK3PXP"))

    def test_new_keys_must_look_real(self):
        self.assertTrue(totp.is_valid("hello world"))  # technically base32...
        with self.assertRaises(totp.TotpError):
            totp.check_new("hello world")  # ...but far too short to be a real setup key
        totp.check_new("JBSW Y3DP EHPK 3PXP")
        totp.check_new(f"otpauth://totp/x?secret={b32(SHA1_KEY)}")

    def test_format(self):
        self.assertEqual(totp.format_code("123456"), "123 456")
        self.assertEqual(totp.format_code("12345678"), "1234 5678")
        self.assertEqual(totp.format_code("7BQ2K"), "7BQ2K")


if __name__ == "__main__":
    unittest.main()
