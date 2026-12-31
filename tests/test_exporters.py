import io
import json
import math
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

from pwvault import exporters, importers, pgp, totp
from pwvault.models import CustomField, Entry
from pwvault.storage import Vault

FAST_KDF = {"memory_cost": 1024, "iterations": 1, "lanes": 1}
MASTER = "correct horse battery staple 42!"
PASSPHRASE = "Export-Passphrase-Lantern-58"


def sample_entries() -> list[Entry]:
    """Also the cases for Android's ExportParityTest (see tools/make_export_cases.py)."""
    return [
        Entry(title="GitHub", username="octocat", email="octo@example.com", password="pa,ss\"word\nline2",
              urls=["https://github.com", "https://gist.github.com"], notes="Recovery: see drawer", folder="Work",
              totp="JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
              custom_fields=[CustomField("PIN", "1234", True)],
              password_history=[{"password": "old-pw", "retired": 1700000000.5}]),
        Entry(title="Notes only", item_type="note", notes="Line 1\r\nLine 2, with comma"),
        Entry(title="Ünïcödé ✓", username="名前", password="пароль"),
    ]


def rich_entries() -> list[Entry]:
    """sample_entries plus the other kinds of item, for the Bitwarden and Proton Pass exports."""
    return sample_entries() + [
        Entry(title="Visa", item_type="card", folder="Personal", created=1700000000.25, modified=1700000123.75,
              custom_fields=[CustomField("Cardholder name", "Jane Doe"), CustomField("Number", "4111111111111111", True),
                             CustomField("Pin", "9876", True)]),
        Entry(title="Shopping alias", item_type="alias", email="shop.xyz@passmail.net"),
        Entry(title="Old intranet", item_type="note", folder="Work (Trash)", notes="secure note body"),
        Entry(title="Office WiFi", item_type="other", password="wifi-pass", custom_fields=[CustomField("Ssid", "CorpNet")]),
        Entry(title="Mail", email="me@example.com", password="pw2", urls=["https://www.example.org/login"],
              totp="otpauth://totp/Mail:me?secret=JBSWY3DPEHPK3PXP&issuer=Mail"),
        Entry(title="Passport", item_type="identity", username="jdoe", custom_fields=[CustomField("Passport number", "X1", True)]),
    ]


def _ms(seconds: float) -> int:
    return math.floor(seconds * 1000)


def _same_codes(a: str, b: str) -> bool:
    return (not a and not b) or totp.current_code(a, now=1_700_000_000)[0] == totp.current_code(b, now=1_700_000_000)[0]


class ExportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def test_csv_format(self):
        text = exporters.to_csv(sample_entries())
        lines = text.split("\r\n")
        self.assertEqual(lines[0], "name,url,username,email,password,note,totp,folder,type")
        self.assertTrue(text.endswith("\r\n"))
        self.assertIn('"pa,ss""word\nline2"', text)  # quoted, quotes doubled
        self.assertIn('"https://github.com, https://gist.github.com"', text)

    def test_csv_round_trip(self):
        path = self.dir / "export.csv"
        exporters.write_text_file(path, exporters.to_csv(sample_entries()))
        result = importers.import_file(path)
        got = {e.title: e for e in result.entries}
        for want in sample_entries():
            e = got[want.title]
            self.assertEqual((e.username, e.email, e.password, e.urls, e.notes.replace("\r\n", "\n"), e.totp, e.folder,
                              e.item_type),
                             (want.username, want.email, want.password, want.urls, want.notes.replace("\r\n", "\n"),
                              want.totp, want.folder, want.item_type), want.title)

    def test_json_round_trip_keeps_everything(self):
        path = self.dir / "export.json"
        exporters.write_text_file(path, exporters.to_json(sample_entries()))
        doc = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual((doc["format"], doc["version"]), ("LocalPasswordVault-export", 1))
        got = {e.title: e for e in importers.import_file(path).entries}
        for want in sample_entries():
            e = got[want.title]
            self.assertEqual((e.password, e.notes, e.custom_fields, e.password_history, e.urls),
                             (want.password, want.notes, want.custom_fields, want.password_history, want.urls))
            self.assertNotEqual(e.id, want.id)  # fresh ids, so re-importing never collides

    def _import(self, name: str, data, secret: str = PASSPHRASE) -> dict[str, Entry]:
        path = self.dir / name
        exporters.write_file(path, data)
        asked = []
        result = importers.import_file(path, lambda kind, _name: asked.append(kind) or secret)
        self.assertEqual(len(asked), 1)
        self.assertFalse(result.plaintext_on_disk)
        return {e.title: e for e in result.entries}

    def test_bitwarden_export_round_trip(self):
        entries = rich_entries()
        data = exporters.to_bitwarden_encrypted(entries, PASSPHRASE)
        doc = json.loads(data)
        self.assertEqual({k: doc[k] for k in ("encrypted", "passwordProtected", "kdfType", "kdfIterations", "kdfMemory",
                                               "kdfParallelism")},
                         {"encrypted": True, "passwordProtected": True, **exporters.BITWARDEN_KDF})
        self.assertNotIn("Jane Doe", data)
        got = self._import("bitwarden.json", data)
        self.assertEqual(set(got), {e.title for e in entries})
        for want in entries:
            e = got[want.title]
            with self.subTest(want.title):
                self.assertEqual((e.notes, e.folder, e.password, e.urls, e.totp),
                                 (want.notes, want.folder, want.password, want.urls, want.totp))
                self.assertEqual((round(e.created * 1000), round(e.modified * 1000)),
                                 (_ms(want.created), _ms(want.modified)))
                self.assertEqual(e.password_history, want.password_history)
                if exporters._is_login(want):  # an alias or Wi-Fi item with login details comes back as a login
                    self.assertEqual(e.item_type, "login")
                    self.assertEqual(e.custom_fields, want.custom_fields)
                    self.assertEqual(e.login_name, want.login_name)
                    if want.username:  # (an email-only login is a username in Bitwarden)
                        self.assertEqual((e.username, e.email), (want.username, want.email))
                else:  # login details of a note, card or identity are fields (the email box comes back)
                    self.assertEqual(e.item_type, want.item_type)
                    details = [CustomField(n, v, h) for n, v, h in exporters._login_details_as_fields(want)
                               if n != "Email"]
                    self.assertEqual(e.custom_fields, details + want.custom_fields)
                    self.assertEqual((e.username, e.email), ("", want.email))
        with self.assertRaisesRegex(importers.ImportFailed, "Incorrect password"):
            self._import("bitwarden2.json", data, secret="wrong")

    def test_bitwarden_document(self):
        doc = exporters.to_bitwarden(rich_entries())
        self.assertFalse(doc["encrypted"])
        self.assertEqual([f["name"] for f in doc["folders"]], ["Work", "Personal", "Work (Trash)"])
        items = {i["name"]: i for i in doc["items"]}
        github = items["GitHub"]
        self.assertEqual(github["type"], 1)
        self.assertEqual(github["folderId"], doc["folders"][0]["id"])
        self.assertEqual(github["login"]["uris"], [{"match": None, "uri": "https://github.com"},
                                                   {"match": None, "uri": "https://gist.github.com"}])
        self.assertEqual(github["fields"][0], {"name": "Email", "value": "octo@example.com", "type": 0, "linkedId": None})
        self.assertEqual(github["passwordHistory"], [{"lastUsedDate": "2023-11-14T22:13:20.500Z", "password": "old-pw"}])
        self.assertEqual(items["Notes only"]["secureNote"], {"type": 0})
        self.assertEqual((items["Visa"]["type"], items["Visa"]["creationDate"]), (3, "2023-11-14T22:13:20.250Z"))
        self.assertEqual(items["Passport"]["fields"][0], {"name": "Username", "value": "jdoe", "type": 0, "linkedId": None})
        self.assertEqual(items["Mail"]["login"]["username"], "me@example.com")
        self.assertEqual(len({i["id"] for i in doc["items"]}), len(doc["items"]))

    def test_proton_export_round_trip(self):
        entries = rich_entries()
        data = exporters.to_proton_pgp_zip(entries, PASSPHRASE)
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            self.assertEqual(archive.namelist(), ["Proton Pass/data.pgp"])
            armored = archive.read("Proton Pass/data.pgp")
        self.assertTrue(armored.startswith(pgp.ARMOR_BEGIN))  # Proton Pass reads it as armored text
        got = self._import("Proton Pass export.zip", data)
        self.assertEqual(set(got), {e.title for e in entries})
        for want in entries:
            e = got[want.title]
            with self.subTest(want.title):
                self.assertEqual((e.notes, e.folder), (want.notes, want.folder))
                self.assertEqual((int(e.created), int(e.modified)), (int(want.created), int(want.modified)))
                if exporters._is_login(want):
                    self.assertEqual(e.item_type, "login")
                    self.assertEqual((e.password, e.urls, e.username, e.email, e.custom_fields),
                                     (want.password, want.urls, want.username, want.email, want.custom_fields))
                    self.assertTrue(_same_codes(e.totp, want.totp))
                else:  # notes, cards, identities: a note, with any login details as fields
                    self.assertEqual(e.item_type, "note")
                    details = [CustomField(n, v, h) for n, v, h in exporters._login_details_as_fields(want)]
                    self.assertEqual(e.custom_fields, details + want.custom_fields)
        with self.assertRaisesRegex(importers.ImportFailed, "Incorrect passphrase"):
            self._import("Proton Pass export 2.zip", data, secret="wrong")

    def test_proton_document(self):
        doc = exporters.to_proton(rich_entries())
        self.assertGreaterEqual(tuple(map(int, doc["version"].split("."))), (1, 18, 0))  # no username migration
        vaults = {v["name"]: v for v in doc["vaults"].values()}
        self.assertEqual(set(vaults), {"Work", "Local Password Vault", "Personal"})
        self.assertEqual(vaults["Local Password Vault"]["description"], exporters.PROTON_NO_FOLDER_DESCRIPTION)
        work = {i["data"]["metadata"]["name"]: i for i in vaults["Work"]["items"]}
        self.assertEqual(work["Old intranet"]["state"], 2)  # trashed again
        github = work["GitHub"]["data"]
        self.assertEqual(github["content"]["autofillUrls"], [{"url": "https://github.com", "mode": 0},
                                                             {"url": "https://gist.github.com", "mode": 0}])
        self.assertEqual(github["content"]["totpUri"], "otpauth://totp/GitHub?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP")
        self.assertEqual(github["extraFields"], [{"fieldName": "PIN", "type": "hidden", "data": {"content": "1234"}}])
        for vault in doc["vaults"].values():
            for item in vault["items"]:
                self.assertIn(item["data"]["type"], ("login", "note"))
                self.assertEqual(set(item["data"]["metadata"]), {"name", "note", "itemUuid"})
        self.assertEqual(exporters._otpauth(Entry(title="A b/ü", totp="jbsw y3dp-ehpk 3pxp==")),
                         "otpauth://totp/A%20b%2F%C3%BC?secret=JBSWY3DPEHPK3PXP")

    def test_encrypted_exports_never_replace_the_vault(self):
        vault_path = self.dir / "vault.lpv"
        Vault.create(vault_path, MASTER, kdf_params=FAST_KDF).add_entries(sample_entries())
        before = vault_path.read_bytes()
        with self.assertRaisesRegex(OSError, "the vault itself"):
            exporters.write_file(vault_path, exporters.to_proton_pgp_zip(sample_entries(), PASSPHRASE),
                                 vault_path=vault_path)
        self.assertEqual(vault_path.read_bytes(), before)
        self.assertEqual([p.name for p in self.dir.iterdir() if p.name.endswith(".tmp")], [])

    def test_plain_export_never_replaces_the_vault(self):
        vault_path = self.dir / "vault.lpv"
        vault = Vault.create(vault_path, MASTER, kdf_params=FAST_KDF)
        vault.add_entries(sample_entries())  # the second save also writes vault.lpv.bak
        before = {p.name: p.read_bytes() for p in self.dir.iterdir()}
        self.assertIn("vault.lpv.bak", before)
        text = exporters.to_csv(sample_entries())
        targets = [vault_path, self.dir / "sub" / ".." / "vault.lpv", self.dir / "vault.lpv.bak"]
        if sys.platform == "win32":  # the same file there; on Linux VAULT.LPV is a different file
            targets.append(self.dir / "VAULT.LPV")
        for target in targets:
            with self.assertRaisesRegex(OSError, "the vault itself", msg=str(target)):
                exporters.write_text_file(target, text, vault_path=vault_path)
        self.assertEqual({p.name: p.read_bytes() for p in self.dir.iterdir()}, before)  # nothing changed or left behind
        self.assertEqual(len(Vault.unlock(vault_path, MASTER).entries), 3)
        exporters.write_text_file(self.dir / "export.csv", text, vault_path=vault_path)  # any other name is fine
        self.assertTrue((self.dir / "export.csv").is_file())


if __name__ == "__main__":
    unittest.main()
