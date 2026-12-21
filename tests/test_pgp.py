import hashlib
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms

from pwvault import importers, pgp
from pwvault.pgp import modes

SECRET = "correct horse export 42"
GPG = importers.find_gpg()
DATA = ("Ünïcödé export ✓\n" * 20000).encode("utf-8")  # ~400 KB: long lengths and GnuPG's partial lengths


def craft(data: bytes, passphrase: str, spec: bytes, cipher: int = 9, session_cipher: int | None = 9) -> bytes:
    """A message built by hand: ``spec`` is the string-to-key specifier; with ``session_cipher`` a random
    session key is wrapped in the passphrase packet (as OpenPGP.js - Proton Pass - does)."""
    key, _ = pgp._s2k(spec, passphrase.encode("utf-8"), pgp._AES_KEY_BYTES[cipher])
    if session_cipher is None:
        session, wrapped = key, b""
    else:
        session = os.urandom(pgp._AES_KEY_BYTES[session_cipher])
        encryptor = Cipher(algorithms.AES(key), modes.CFB(bytes(16))).encryptor()
        wrapped = encryptor.update(bytes([session_cipher]) + session) + encryptor.finalize()
    prefix = os.urandom(16)
    plain = prefix + prefix[-2:] + pgp._packet(11, b"b\x00\x00\x00\x00\x00" + data) + b"\xd3\x14"
    plain += hashlib.sha1(plain).digest()
    encryptor = Cipher(algorithms.AES(session), modes.CFB(bytes(16))).encryptor()
    return (pgp._packet(3, bytes([4, cipher]) + spec + wrapped)
            + pgp._packet(18, b"\x01" + encryptor.update(plain) + encryptor.finalize()))


def gpg(args: list[str], data: bytes, passphrase: str = SECRET) -> bytes:
    with tempfile.TemporaryDirectory() as tmp:
        source, target = Path(tmp) / "in", Path(tmp) / "out"
        source.write_bytes(data)
        subprocess.run([GPG, "--batch", "--yes", "--quiet", "--no-symkey-cache", "--pinentry-mode", "loopback",
                        "--passphrase-fd", "0", *args, "--output", str(target), str(source)],
                       input=passphrase.encode("utf-8") + b"\n", check=True, capture_output=True,
                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return target.read_bytes()


class PgpTests(unittest.TestCase):
    def test_round_trip(self):
        armored = pgp.encrypt(DATA, SECRET)
        self.assertTrue(armored.startswith(pgp.ARMOR_BEGIN + b"\n\n"))
        self.assertTrue(armored.rstrip().endswith(pgp.ARMOR_END))
        self.assertEqual(pgp.decrypt(armored, SECRET), DATA)
        self.assertEqual(pgp.decrypt(pgp.encrypt(b"", SECRET, armored=False), SECRET), b"")
        self.assertEqual(pgp.decrypt(pgp.encrypt(b"x", "pässwörd ✓"), "pässwörd ✓"), b"x")
        # armor with Windows line endings and headers is fine too
        lines = armored.decode().split("\n")
        crlf = "\r\n".join([lines[0], "Version: Test 1", "Comment: hello"] + lines[1:]).encode()
        self.assertEqual(pgp.decrypt(crlf, SECRET), DATA)

    def test_same_settings_as_proton_pass(self):
        message = pgp.dearmor(pgp.encrypt(b"x", SECRET))
        (tag, body), (tag2, _) = list(pgp._packets(message))
        self.assertEqual((tag, tag2), (3, 18))  # passphrase packet, integrity-protected data
        self.assertEqual((body[0], body[1], body[2], body[3], body[12]), (4, 9, 3, 8, 255))  # AES-256, SHA-256, 255

    def test_wrong_passphrase(self):
        armored = pgp.encrypt(b"secret", SECRET)
        for _ in range(20):  # (the quick check makes this reliable)
            with self.assertRaises(pgp.WrongPassphrase):
                pgp.decrypt(armored, "wrong " + os.urandom(4).hex())

    def test_tampering_is_detected(self):
        message = bytearray(pgp.encrypt(b"pay 10 dollars to alice" * 10, SECRET, armored=False))
        message[-5] ^= 0x01
        with self.assertRaises(pgp.PgpError) as ctx:
            pgp.decrypt(bytes(message), SECRET)
        self.assertNotIsInstance(ctx.exception, pgp.WrongPassphrase)
        self.assertIn("integrity", str(ctx.exception))
        with self.assertRaises(pgp.PgpError):
            pgp.decrypt(bytes(message[:-30]), SECRET)  # cut off

    def test_damaged_armor(self):
        armored = bytearray(pgp.encrypt(b"x" * 100, SECRET))
        armored[armored.index(b"\n\n") + 5] ^= 0x01  # a different base64 letter
        with self.assertRaisesRegex(pgp.PgpError, "damaged"):
            pgp.decrypt(bytes(armored), SECRET)

    def test_not_a_message(self):
        for data in (b"hello", b"", b"\x01\x02", pgp.ARMOR_BEGIN + b"\n\nAAAA"):
            with self.assertRaises(pgp.PgpError):
                pgp.decrypt(data, SECRET)

    def test_session_key_argon2_and_older_variants(self):
        salt = os.urandom(8)
        cases = {
            "wrapped session key, like OpenPGP.js / Proton Pass": (bytes([3, 8]) + salt + b"\xff", 9, 9),
            "AES-128 session key under AES-256": (bytes([3, 10]) + salt + b"\x60", 9, 7),
            "AES-192, SHA-1, no session key": (bytes([3, 2]) + salt + b"\x10", 8, None),
            "salted S2K": (bytes([1, 8]) + salt, 7, None),
            "simple S2K": (bytes([0, 8]), 9, 9),
            "Argon2 (RFC 9580)": (bytes([4]) + os.urandom(16) + bytes([1, 4, 16]), 9, 9),
        }
        for name, (spec, cipher, session_cipher) in cases.items():
            with self.subTest(name):
                message = craft(DATA, SECRET, spec, cipher, session_cipher)
                self.assertEqual(pgp.decrypt(pgp.armor(message), SECRET), DATA)
                with self.assertRaises(pgp.WrongPassphrase):
                    pgp.decrypt(message, SECRET + "!")

    def test_refuses_messages_without_integrity_check_or_passphrase(self):
        unprotected = pgp._packet(3, bytes([4, 9, 3, 8]) + os.urandom(8) + b"\x60") + pgp._packet(9, os.urandom(64))
        with self.assertRaisesRegex(pgp.PgpError, "integrity"):
            pgp.decrypt(unprotected, SECRET)
        to_a_key = pgp._packet(1, os.urandom(40)) + pgp._packet(18, b"\x01" + os.urandom(64))
        with self.assertRaisesRegex(pgp.PgpError, "encrypted to a key"):
            pgp.decrypt(to_a_key, SECRET)
        aead = pgp._packet(3, bytes([4, 9, 3, 8]) + os.urandom(8) + b"\x60") + pgp._packet(18, b"\x02" + os.urandom(64))
        with self.assertRaises(pgp.Unsupported):
            pgp.decrypt(aead, SECRET)

    def test_size_limit(self):
        with self.assertRaisesRegex(pgp.PgpError, "more data"):
            pgp.decrypt(pgp.encrypt(b"x" * 1000, SECRET), SECRET, max_size=999)


@unittest.skipUnless(GPG, "GnuPG not installed")
class GnuPGTests(unittest.TestCase):
    def test_gnupg_opens_our_messages(self):
        self.assertEqual(gpg(["--decrypt"], pgp.encrypt(DATA, SECRET)), DATA)
        self.assertEqual(gpg(["--decrypt"], pgp.encrypt(DATA, SECRET, armored=False)), DATA)

    def test_we_open_gnupg_messages(self):
        variants = [
            ["--symmetric"],  # GnuPG's defaults
            ["--symmetric", "--armor", "--cipher-algo", "AES256"],
            ["--symmetric", "--cipher-algo", "AES128", "--compress-algo", "zlib"],
            ["--symmetric", "--cipher-algo", "AES192", "--compress-algo", "bzip2", "--s2k-digest-algo", "SHA512"],
            ["--symmetric", "--compress-algo", "none", "--s2k-count", "65011712", "--rfc4880",
             "--cipher-algo", "AES256"],
        ]
        for args in variants:
            with self.subTest(" ".join(args)):
                self.assertEqual(pgp.decrypt(gpg(args, DATA), SECRET), DATA)

    def test_importer_falls_back_to_gnupg(self):
        ocb = gpg(["--symmetric", "--armor", "--force-ocb"], b'{"vaults": {}}')
        with self.assertRaises(pgp.Unsupported):
            pgp.decrypt(ocb, SECRET)
        self.assertEqual(importers.decrypt_pgp(ocb, SECRET), b'{"vaults": {}}')
        with self.assertRaisesRegex(importers.ImportFailed, "passphrase"):
            importers.decrypt_pgp(pgp.encrypt(b"x", SECRET), "wrong")


if __name__ == "__main__":
    unittest.main()
