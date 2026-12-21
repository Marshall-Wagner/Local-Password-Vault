import binascii
import gzip
import io
import json
import os
import struct
import subprocess
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

from pwvault import importers
from pwvault.importers import ImportCancelled, ImportFailed, import_file, parse_csv

PROTON_EXPORT = {
    "version": "1.30.0",
    "userId": "user",
    "encrypted": False,
    "vaults": {
        "share1": {
            "name": "Personal",
            "description": "",
            "display": {"color": 0, "icon": 0},
            "items": [
                {
                    "itemId": "a", "shareId": "share1", "state": 1, "aliasEmail": None,
                    "contentFormatVersion": 6, "createTime": 1700000000, "modifyTime": 1700000500, "pinned": False,
                    "data": {
                        "metadata": {"name": "GitHub", "note": "work account", "itemUuid": "u1"},
                        "extraFields": [
                            {"fieldName": "Recovery code", "type": "hidden", "data": {"content": "RC-1234"}},
                            {"fieldName": "Backup 2FA", "type": "totp", "data": {"totpUri": "otpauth://totp/x?secret=ABC"}},
                        ],
                        "type": "login",
                        "content": {
                            "itemEmail": "octocat@example.com", "itemUsername": "octocat", "password": "hunter2",
                            "urls": ["https://github.com/"], "totpUri": "otpauth://totp/GitHub?secret=JBSWY3DPEHPK3PXP",
                            "autofillUrls": [{"url": "https://github.com/", "mode": 0},
                                             {"url": "https://gist.github.com/", "mode": 1}],
                            "passkeys": [{"keyId": "k"}],
                        },
                    },
                },
                {
                    "itemId": "b", "shareId": "share1", "state": 1, "createTime": 1700000000, "modifyTime": 1700000000,
                    "data": {"metadata": {"name": "", "note": ""}, "extraFields": [], "type": "login",
                             "content": {"itemEmail": "me@example.com", "itemUsername": "", "password": "pw2",
                                         "urls": ["https://www.example.org/login"], "totpUri": "", "passkeys": []}},
                },
                {
                    "itemId": "c", "shareId": "share1", "state": 1, "createTime": 1700000000, "modifyTime": 1700000000,
                    "data": {"metadata": {"name": "Visa", "note": ""}, "extraFields": [], "type": "creditCard",
                             "content": {"cardholderName": "Jane Doe", "cardType": 0, "number": "4111111111111111",
                                         "verificationNumber": "123", "expirationDate": "2028-03", "pin": "9876"}},
                },
                {
                    "itemId": "d", "shareId": "share1", "state": 1, "aliasEmail": "shop.xyz@passmail.net",
                    "createTime": 1700000000, "modifyTime": 1700000000,
                    "data": {"metadata": {"name": "Shopping alias", "note": ""}, "extraFields": [], "type": "alias",
                             "content": {}},
                },
            ],
        },
        "share2": {
            "name": "Work",
            "items": [
                {
                    "itemId": "e", "shareId": "share2", "state": 2, "createTime": 1700000000, "modifyTime": 1700000000,
                    "data": {"metadata": {"name": "Old intranet", "note": "secure note body"}, "extraFields": [],
                             "type": "note", "content": {}},
                },
                {
                    "itemId": "f", "shareId": "share2", "state": 1, "createTime": 1700000000, "modifyTime": 1700000000,
                    "data": {"metadata": {"name": "Office WiFi", "note": ""}, "extraFields": [], "type": "wifi",
                             "content": {"ssid": "CorpNet", "password": "wifi-pass", "security": 1,
                                         "sections": [{"sectionName": "Extra",
                                                       "sectionFields": [{"fieldName": "Router", "type": "text",
                                                                          "data": {"content": "192.168.1.1"}}]}]}},
                },
            ],
        },
    },
}


BITWARDEN_EXPORT = {"encrypted": False, "folders": [{"id": "f1", "name": "Banking"}], "items": [
    {"type": 1, "name": "Bank", "folderId": "f1", "notes": "pin is 0000",
     "login": {"username": "u", "password": "p@ss Wörd", "totp": None, "uris": [{"uri": "https://bank.com"}]},
     "fields": [{"name": "PIN", "value": "1234", "type": 1}]},
    {"type": 2, "name": "Secure note", "notes": "hello", "login": None}]}


def bitwarden_protected_export(inner: dict, password: str, kdf: str = "pbkdf2") -> dict:
    """Build a Bitwarden "Password protected" export the way Bitwarden does (for tests)."""
    import base64
    import hashlib

    from cryptography.hazmat.primitives import hashes, hmac, padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
    from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

    salt = base64.b64encode(os.urandom(16)).decode()
    if kdf == "pbkdf2":
        settings = {"kdfType": 0, "kdfIterations": 100_000, "kdfMemory": None, "kdfParallelism": None}
        key = PBKDF2HMAC(hashes.SHA256(), 32, salt.encode(), 100_000).derive(password.encode())
    else:
        settings = {"kdfType": 1, "kdfIterations": 3, "kdfMemory": 16, "kdfParallelism": 2}
        key = Argon2id(salt=hashlib.sha256(salt.encode()).digest(), length=32, iterations=3, lanes=2,
                       memory_cost=16 * 1024).derive(password.encode())
    enc = HKDFExpand(hashes.SHA256(), 32, b"enc").derive(key)
    mac = HKDFExpand(hashes.SHA256(), 32, b"mac").derive(key)

    def encrypt(text: str) -> str:
        iv = os.urandom(16)
        padder = padding.PKCS7(128).padder()
        body = padder.update(text.encode()) + padder.finalize()
        encryptor = Cipher(algorithms.AES(enc), modes.CBC(iv)).encryptor()
        ciphertext = encryptor.update(body) + encryptor.finalize()
        tag = hmac.HMAC(mac, hashes.SHA256())
        tag.update(iv + ciphertext)
        return "2." + "|".join(base64.b64encode(p).decode() for p in (iv, ciphertext, tag.finalize()))

    return {"encrypted": True, "passwordProtected": True, "salt": salt, **settings,
            "encKeyValidation_DO_NOT_EDIT": encrypt("4ce2d6f1-7f4c-4b5e-9a3e-0c6d2f1b8e77"),
            "data": encrypt(json.dumps(inner))}


def proton_zip(payload_name="data.json", payload=None, extra=None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(f"Proton Pass/{payload_name}", payload if payload is not None else json.dumps(PROTON_EXPORT))
        for name, data in (extra or {}).items():
            zf.writestr(name, data)
    return buf.getvalue()


# --- minimal ZipCrypto writer (Python's zipfile can read but not write encrypted ZIPs)
_CRC_TABLE = []
for _n in range(256):
    _c = _n
    for _ in range(8):
        _c = (_c >> 1) ^ 0xEDB88320 if _c & 1 else _c >> 1
    _CRC_TABLE.append(_c)


def _zipcrypto_encrypt(data: bytes, password: bytes, crc: int) -> bytes:
    keys = [0x12345678, 0x23456789, 0x34567890]

    def crc32_byte(old, b):
        return (old >> 8) ^ _CRC_TABLE[(old ^ b) & 0xFF]

    def update(b):
        keys[0] = crc32_byte(keys[0], b)
        keys[1] = ((keys[1] + (keys[0] & 0xFF)) * 134775813 + 1) & 0xFFFFFFFF
        keys[2] = crc32_byte(keys[2], keys[1] >> 24)

    def stream_byte():
        temp = (keys[2] | 2) & 0xFFFF
        return ((temp * (temp ^ 1)) >> 8) & 0xFF

    for b in password:
        update(b)
    out = bytearray()
    for p in os.urandom(11) + bytes([crc >> 24]) + data:
        out.append(p ^ stream_byte())
        update(p)
    return bytes(out)


def encrypted_zip(name: str, data: bytes, password: bytes) -> bytes:
    crc = binascii.crc32(data)
    body = _zipcrypto_encrypt(data, password, crc)
    fname = name.encode()
    local = struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 1, 0, 0, 0x21, crc, len(body), len(data), len(fname), 0)
    central = struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, 20, 20, 1, 0, 0, 0x21, crc, len(body), len(data),
                          len(fname), 0, 0, 0, 0, 0, 0)
    offset = len(local) + len(fname) + len(body)
    cd = central + fname
    end = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1, len(cd), offset, 0)
    return local + fname + body + cd + end


class ImporterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name: str, data: bytes | str) -> Path:
        path = self.dir / name
        path.write_bytes(data.encode() if isinstance(data, str) else data)
        return path

    def by_title(self, result):
        return {e.title: e for e in result.entries}

    # ---------------------------------------------------------------- Proton
    def test_proton_zip_export(self):
        attachment = json.dumps({"vaults": {"x": {"name": "should not import", "items": []}}})
        path = self.write("Proton Pass_export_2026.zip", proton_zip(extra={"Proton Pass/files/notes.json": attachment}))
        result = import_file(path)
        self.assertTrue(result.plaintext_on_disk)
        items = self.by_title(result)
        self.assertEqual(len(result.entries), 6)
        self.assertEqual(len(result.sources), 1, result.sources)  # attachment folder skipped

        gh = items["GitHub"]
        self.assertEqual((gh.username, gh.email, gh.password), ("octocat", "octocat@example.com", "hunter2"))
        self.assertEqual(gh.urls, ["https://github.com/", "https://gist.github.com/"])
        self.assertTrue(gh.totp.startswith("otpauth://"))
        self.assertEqual(gh.notes, "work account")
        self.assertEqual(gh.folder, "Personal")
        self.assertEqual(gh.created, 1700000000)
        self.assertEqual({(f.name, f.value, f.hidden) for f in gh.custom_fields},
                         {("Recovery code", "RC-1234", True), ("Backup 2FA", "otpauth://totp/x?secret=ABC", True)})
        self.assertTrue(any("passkey" in w for w in result.warnings))

        self.assertIn("example.org", items)  # untitled item named after its site
        self.assertEqual(items["example.org"].login_name, "me@example.com")

        card = items["Visa"]
        self.assertEqual(card.item_type, "card")
        fields = {f.name: f for f in card.custom_fields}
        self.assertEqual(fields["Number"].value, "4111111111111111")
        self.assertTrue(fields["Number"].hidden and fields["Verification number"].hidden and fields["Pin"].hidden)
        self.assertFalse(fields["Expiration date"].hidden)

        self.assertEqual(items["Shopping alias"].email, "shop.xyz@passmail.net")
        self.assertEqual(items["Old intranet"].folder, "Work (Trash)")
        self.assertEqual(items["Old intranet"].notes, "secure note body")
        wifi = items["Office WiFi"]
        self.assertEqual(wifi.password, "wifi-pass")
        self.assertIn("Extra: Router", {f.name for f in wifi.custom_fields})

    def test_bare_proton_json(self):
        result = import_file(self.write("data.json", json.dumps(PROTON_EXPORT)))
        self.assertEqual(len(result.entries), 6)

    @unittest.skipUnless(importers.find_gpg(), "GnuPG not installed")
    def test_proton_pgp_export(self):
        plain = self.write("plain.json", json.dumps(PROTON_EXPORT))
        armored = self.dir / "data.pgp"
        subprocess.run([importers.find_gpg(), "--batch", "--yes", "--quiet", "--no-symkey-cache", "--pinentry-mode",
                        "loopback", "--passphrase-fd", "0", "--symmetric", "--armor", "--cipher-algo", "AES256",
                        "--output", str(armored), str(plain)], input=b"export passphrase\n", check=True,
                       capture_output=True)
        plain.unlink()
        path = self.write("Proton Pass_export.zip", proton_zip("data.pgp", armored.read_bytes()))
        asked = []

        def ask(kind, name):
            asked.append(kind)
            return "export passphrase"

        result = import_file(path, ask)
        self.assertEqual(asked, ["pgp"])
        self.assertEqual(len(result.entries), 6)
        self.assertFalse(result.plaintext_on_disk)

        with self.assertRaises(ImportFailed) as ctx:
            import_file(path, lambda kind, name: "wrong passphrase")
        self.assertIn("passphrase", str(ctx.exception).lower())
        with self.assertRaises(ImportCancelled):
            import_file(path, lambda kind, name: None)

    def test_proton_csv_with_card_in_note(self):
        card_note = json.dumps({"note": "my card", "cardholderName": "Jane", "number": "4111", "pin": "1"})
        rows = [
            ["type", "name", "url", "autofillUrls", "email", "username", "password", "note", "totp",
             "createTime", "modifyTime", "vault"],
            ["login", "Shop", "https://a.com, https://b.com", '[{"url":"https://c.com","mode":1}]', "me@x.com", "",
             " spaced pw ", "multi\nline", "", "1700000000", "1700000100", "Personal"],
            ["creditCard", "Card", "", "", "", "", "", card_note, "", "1700000000", "1700000000", "Personal"],
        ]
        buf = io.StringIO()
        import csv
        csv.writer(buf).writerows(rows)
        entries, warnings, fmt = parse_csv(buf.getvalue())
        self.assertEqual(fmt, "Proton Pass CSV")
        shop, card = entries
        self.assertEqual(shop.urls, ["https://a.com", "https://b.com", "https://c.com"])
        self.assertEqual(shop.password, " spaced pw ")  # passwords are never trimmed
        self.assertEqual(shop.notes, "multi\nline")
        self.assertEqual(shop.login_name, "me@x.com")
        self.assertEqual(shop.modified, 1700000100)
        self.assertEqual(card.item_type, "card")
        self.assertEqual(card.notes, "my card")
        self.assertEqual({f.name for f in card.custom_fields}, {"Cardholder name", "Number", "Pin"})

    # ----------------------------------------------------------- other formats
    def test_chrome_and_bitwarden_csv(self):
        entries, _, fmt = parse_csv("name,url,username,password,note\nsite,https://s.com,bob,pw,\n")
        self.assertEqual(fmt, "Chrome/Edge CSV")
        self.assertEqual((entries[0].title, entries[0].username, entries[0].password), ("site", "bob", "pw"))
        bw = ("folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n"
              "Social,,login,Twitter,,,0,https://twitter.com,al,pw1,\n")
        entries, _, fmt = parse_csv(bw)
        self.assertEqual(fmt, "Bitwarden CSV")
        self.assertEqual((entries[0].folder, entries[0].urls, entries[0].password),
                         ("Social", ["https://twitter.com"], "pw1"))

    def test_semicolon_csv_and_unknown_header(self):
        entries, _, _ = parse_csv("Title;Username;Password;URL\nBank;me;p;bank.com\n")
        self.assertEqual(entries[0].title, "Bank")
        entries, warnings, _ = parse_csv("a,b,c\n1,2,3\n")
        self.assertEqual(entries, [])
        self.assertTrue(warnings)

    def test_bitwarden_json(self):
        doc = {"encrypted": False, "folders": [{"id": "f1", "name": "Banking"}], "items": [
            {"type": 1, "name": "Bank", "folderId": "f1", "notes": None,
             "login": {"username": "u", "password": "p", "totp": None, "uris": [{"uri": "https://bank.com"}]},
             "fields": [{"name": "PIN", "value": "1234", "type": 1}]}]}
        result = import_file(self.write("bitwarden.json", json.dumps(doc)))
        entry = result.entries[0]
        self.assertEqual((entry.folder, entry.password, entry.urls), ("Banking", "p", ["https://bank.com"]))
        self.assertTrue(entry.custom_fields[0].hidden)

    def test_bitwarden_password_protected(self):
        for kdf in ("pbkdf2", "argon2"):
            doc = bitwarden_protected_export(BITWARDEN_EXPORT, "bw export pass", kdf)
            path = self.write(f"bitwarden_{kdf}.json", json.dumps(doc))
            asked = []
            result = import_file(path, lambda kind, name: asked.append(kind) or "bw export pass")
            self.assertEqual(asked, ["bitwarden"])
            self.assertFalse(result.plaintext_on_disk)  # the file on disk stays encrypted
            bank = next(e for e in result.entries if e.title == "Bank")
            self.assertEqual((bank.username, bank.password, bank.folder, bank.urls),
                             ("u", "p@ss Wörd", "Banking", ["https://bank.com"]))
            self.assertTrue(bank.custom_fields[0].hidden)
            self.assertIn("Bitwarden JSON (password protected)", result.sources[0])
            with self.assertRaises(ImportFailed) as ctx:
                import_file(path, lambda kind, name: "wrong password")
            self.assertIn("Incorrect password", str(ctx.exception))
            with self.assertRaises(ImportCancelled):
                import_file(path, lambda kind, name: None)

    def test_bitwarden_account_restricted_explained(self):
        doc = {"encrypted": True, "encKeyValidation_DO_NOT_EDIT": "2.a|b|c", "folders": [],
               "items": [{"type": 1, "name": "2.x|y|z", "login": {"password": "2.x|y|z"}}]}
        result = import_file(self.write("bw_account.json", json.dumps(doc)))
        self.assertEqual(result.entries, [])
        self.assertIn("account restricted", result.warnings[0])
        self.assertIn("Password protected", result.warnings[0])

    def test_own_json_export_format(self):
        doc = {"format": "LocalPasswordVault-export", "version": 1, "entries": [
            {"title": "From Android", "password": "x", "id": "same-id", "custom_fields": [{"name": "a", "value": "b"}]}]}
        result = import_file(self.write("export.json", json.dumps(doc)))
        entry = result.entries[0]
        self.assertEqual((entry.title, entry.password), ("From Android", "x"))
        self.assertNotEqual(entry.id, "same-id")  # fresh ids so re-imports never collide
        self.assertEqual(result.sources, ["export.json - Local Password Vault JSON, 1 item(s)"])

    # ---------------------------------------------------------------- archives
    def test_tar_gz_and_gz_and_nested_zip(self):
        csv_bytes = b"name,url,username,password\nA,https://a.com,u,p\n"
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            info = tarfile.TarInfo("exports/chrome.csv")
            info.size = len(csv_bytes)
            tf.addfile(info, io.BytesIO(csv_bytes))
            link = tarfile.TarInfo("exports/link.csv")
            link.type = tarfile.SYMTYPE
            link.linkname = "/etc/passwd"
            tf.addfile(link)
        self.assertEqual(len(import_file(self.write("backup.tar.gz", buf.getvalue())).entries), 1)

        self.assertEqual(len(import_file(self.write("data.json.gz", gzip.compress(
            json.dumps(PROTON_EXPORT).encode()))).entries), 6)

        outer = io.BytesIO()
        with zipfile.ZipFile(outer, "w") as zf:
            zf.writestr("inner/Proton Pass_export.zip", proton_zip())
            zf.writestr("readme.md", "ignored")
        result = import_file(self.write("outer.zip", outer.getvalue()))
        self.assertEqual(len(result.entries), 6)

    def test_zip_slip_names_are_harmless(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("../../../evil.csv", "name,url,username,password\nE,https://e.com,u,p\n")
        before = set(os.listdir(self.dir.parent))
        result = import_file(self.write("slip.zip", buf.getvalue()))
        self.assertEqual(len(result.entries), 1)
        self.assertEqual(before, set(os.listdir(self.dir.parent)))

    def test_password_protected_zip(self):
        data = encrypted_zip("logins.csv", b"name,url,username,password\nZ,https://z.com,u,zip-pw\n", b"zip secret")
        path = self.write("protected.zip", data)
        result = import_file(path, lambda kind, name: "zip secret")
        self.assertEqual(result.entries[0].password, "zip-pw")
        self.assertFalse(result.plaintext_on_disk)
        with self.assertRaises(ImportFailed):
            import_file(path, lambda kind, name: "wrong")
        with self.assertRaises(ImportCancelled):
            import_file(path, lambda kind, name: None)

    def test_unsupported_and_empty(self):
        result = import_file(self.write("thing.7z", b"7z\xbc\xaf\x27\x1c" + b"\0" * 32))
        self.assertTrue(any("7Z" in w for w in result.warnings))
        result = import_file(self.write("empty.zip", proton_zip(extra={})[:0] or _empty_zip()))
        self.assertEqual(result.entries, [])
        with self.assertRaises(ImportFailed):
            import_file(self.write("broken.zip", b"PK\x03\x04garbage"))

    def test_decompression_bomb_limit(self):
        original = importers.MAX_MEMBER_BYTES
        importers.MAX_MEMBER_BYTES = 1000
        try:
            with self.assertRaises(ImportFailed):
                import_file(self.write("bomb.json.gz", gzip.compress(b"{" + b" " * 50_000 + b"}")))
        finally:
            importers.MAX_MEMBER_BYTES = original


def _empty_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("photo.jpg", b"\xff\xd8")
    return buf.getvalue()


if __name__ == "__main__":
    unittest.main()
