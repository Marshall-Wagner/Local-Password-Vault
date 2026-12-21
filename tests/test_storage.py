import copy
import json
import os
import tempfile
import threading
import time
import unicodedata
import unittest
from pathlib import Path
from unittest import mock

from pwvault import crypto, storage
from pwvault.models import CustomField, Entry
from pwvault.storage import Vault, VaultLockedError

FAST_KDF = {"memory_cost": 1024, "iterations": 1, "lanes": 1}  # keep tests quick
MASTER = "correct horse battery staple 42!"


class VaultTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "vault.lpv"

    def tearDown(self):
        self.tmp.cleanup()

    def _make(self):
        return Vault.create(self.path, MASTER, kdf_params=FAST_KDF)

    def test_round_trip(self):
        vault = self._make()
        entry = Entry(title="Example", username="alice", password="S3cret-Pa55word!", urls=["https://example.com"],
                      custom_fields=[CustomField("PIN", "1234", True)])
        vault.add_entry(entry)
        vault.lock()
        reopened = Vault.unlock(self.path, MASTER)
        self.assertEqual(len(reopened.entries), 1)
        got = reopened.entries[0]
        self.assertEqual((got.title, got.username, got.password), ("Example", "alice", "S3cret-Pa55word!"))
        self.assertEqual(got.custom_fields[0], CustomField("PIN", "1234", True))

    def test_file_contains_no_plaintext(self):
        vault = self._make()
        vault.add_entry(Entry(title="MyBankSite", username="bob@example.com", password="UniqueSecretValue123"))
        raw = self.path.read_bytes()
        for secret in (b"MyBankSite", b"bob@example.com", b"UniqueSecretValue123", MASTER.encode()):
            self.assertNotIn(secret, raw)
        document = json.loads(raw)
        self.assertEqual(document["cipher"], "AES-256-GCM")
        self.assertEqual(document["kdf"]["name"], "argon2id")

    def test_wrong_password(self):
        self._make()
        with self.assertRaises(crypto.WrongPasswordError):
            Vault.unlock(self.path, "not the password")

    def test_tampered_ciphertext_detected(self):
        self._make()
        document = json.loads(self.path.read_bytes())
        ct = bytearray(crypto._b64d(document["ciphertext"], "ct"))
        ct[5] ^= 0x01
        document["ciphertext"] = crypto._b64e(bytes(ct))
        self.path.write_text(json.dumps(document))
        with self.assertRaises(crypto.WrongPasswordError):
            Vault.unlock(self.path, MASTER)

    def test_tampered_header_detected(self):
        self._make()
        document = json.loads(self.path.read_bytes())
        document["kdf"]["iterations"] = 2  # authenticated as associated data
        self.path.write_text(json.dumps(document))
        with self.assertRaises(crypto.WrongPasswordError):
            Vault.unlock(self.path, MASTER)

    def test_rejects_non_vault_and_absurd_kdf(self):
        self.path.write_text('{"hello": "world"}')
        with self.assertRaises(crypto.VaultFormatError):
            Vault.unlock(self.path, MASTER)
        self._make_bad_kdf()

    def _make_bad_kdf(self):
        self.path.unlink()
        self._make()
        document = json.loads(self.path.read_bytes())
        document["kdf"]["memory_cost"] = 10 ** 12
        self.path.write_text(json.dumps(document))
        with self.assertRaises(crypto.VaultFormatError):
            Vault.unlock(self.path, MASTER)

    def test_each_save_uses_new_nonce(self):
        vault = self._make()
        first = json.loads(self.path.read_bytes())["nonce"]
        vault.save()
        second = json.loads(self.path.read_bytes())["nonce"]
        self.assertNotEqual(first, second)

    def test_change_master_password(self):
        vault = self._make()
        vault.add_entry(Entry(title="x", password="y"))
        old_salt = json.loads(self.path.read_bytes())["kdf"]["salt"]
        vault.change_master_password(MASTER, "a whole new master passphrase!", kdf_params=FAST_KDF)
        self.assertNotEqual(old_salt, json.loads(self.path.read_bytes())["kdf"]["salt"])
        vault.lock()
        with self.assertRaises(crypto.WrongPasswordError):
            Vault.unlock(self.path, MASTER)
        self.assertEqual(Vault.unlock(self.path, "a whole new master passphrase!").entries[0].password, "y")
        # The backup must not be left encrypted with the old password.
        backup = self.path.with_name(self.path.name + ".bak")
        with self.assertRaises(crypto.WrongPasswordError):
            Vault.unlock(backup, MASTER)

    def test_change_master_password_wipes_new_key_when_file_stays_busy(self):
        vault = self._make()
        keys = []
        real_derive = crypto.derive_key

        def derive(password, kdf):
            keys.append(real_derive(password, kdf))
            return keys[-1]

        with mock.patch.object(crypto, "derive_key", side_effect=derive), \
                mock.patch.object(Vault, "_exclusive", side_effect=storage.VaultBusyError("busy")):
            with self.assertRaises(storage.VaultBusyError):
                vault.change_master_password(MASTER, "a whole new master passphrase!", kdf_params=FAST_KDF)
        self.assertEqual(len(keys), 2)  # checking the current password, then the new key
        self.assertEqual(keys[-1], bytearray(len(keys[-1])))  # the new key was wiped
        vault.add_entry(Entry(title="still", password="works"))  # the old key still works
        vault.lock()
        self.assertEqual(Vault.unlock(self.path, MASTER).entries[0].title, "still")

    def test_change_master_password_keeps_old_key_when_saving_fails(self):
        vault = self._make()
        with mock.patch.object(storage, "_atomic_write", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                vault.change_master_password(MASTER, "a whole new master passphrase!", kdf_params=FAST_KDF)
        self.assertTrue(vault.verify_master_password(MASTER))
        vault.add_entry(Entry(title="still", password="works"))
        vault.lock()
        self.assertEqual(Vault.unlock(self.path, MASTER).entries[0].title, "still")

    def test_change_master_requires_current(self):
        vault = self._make()
        with self.assertRaises(crypto.WrongPasswordError):
            vault.change_master_password("wrong", "new password here!!", kdf_params=FAST_KDF)

    def test_lock_wipes_state(self):
        vault = self._make()
        vault.add_entry(Entry(title="x", password="y"))
        vault.lock()
        self.assertTrue(vault.is_locked)
        self.assertEqual(vault.entries, [])
        with self.assertRaises(VaultLockedError):
            vault.save()

    def test_create_refuses_to_overwrite(self):
        self._make()
        with self.assertRaises(FileExistsError):
            Vault.create(self.path, MASTER, kdf_params=FAST_KDF)

    def test_add_entries_skips_duplicates(self):
        vault = self._make()
        vault.add_entry(Entry(title="Site", username="u", password="p", urls=["https://a.com"]))
        incoming = [Entry(title="site", username="U", password="p", urls=["https://a.com/"]),
                    Entry(title="Other", username="u", password="p2")]
        self.assertEqual(vault.count_duplicates(incoming), 1)
        self.assertEqual(vault.add_entries(incoming), (1, 1))
        self.assertEqual(len(Vault.unlock(self.path, MASTER).entries), 2)

    def test_update_and_password_history(self):
        vault = self._make()
        entry = Entry(title="Site", password="old-password")
        vault.add_entry(entry)
        entry.set_password("new-password")
        vault.update_entry(entry)
        reopened = Vault.unlock(self.path, MASTER).entries[0]
        self.assertEqual(reopened.password, "new-password")
        self.assertEqual(reopened.password_history[0]["password"], "old-password")

    def test_failed_save_rolls_back(self):
        vault = self._make()
        vault.add_entry(Entry(title="one"))
        vault.path = Path(self.tmp.name) / "missing-dir" / "\0invalid"
        with self.assertRaises((OSError, ValueError)):
            vault.add_entry(Entry(title="two"))
        self.assertEqual([e.title for e in vault.entries], ["one"])

    def test_unicode_password_normalisation(self):
        composed = unicodedata.normalize("NFC", "Café au lait, s'il vous plaît")
        decomposed = unicodedata.normalize("NFD", composed)
        self.assertNotEqual(composed, decomposed)
        Vault.create(self.path, composed, kdf_params=FAST_KDF)
        # The same text typed in decomposed (NFD) form must unlock too.
        Vault.unlock(self.path, decomposed)


class SharedFileTests(unittest.TestCase):
    """The app and the browser extension's helper are separate programs with the same vault file open."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "vault.lpv"
        vault = Vault.create(self.path, MASTER, kdf_params=FAST_KDF)
        vault.add_entry(Entry(title="Shared", password="pw-0"))
        vault.lock()

    def open(self) -> Vault:
        return Vault.unlock(self.path, MASTER)

    def titles(self) -> set[str]:
        return {e.title for e in self.open().entries}

    def test_changes_from_both_programs_are_kept(self):
        app, helper = self.open(), self.open()
        helper.add_entry(Entry(title="From the extension"))
        app.add_entry(Entry(title="From the app"))
        helper.delete_entry(next(e.id for e in helper.entries if e.title == "Shared"))
        self.assertEqual(self.titles(), {"From the extension", "From the app"})

    def test_a_save_during_unlock_is_noticed(self):
        # Another program saves while this one is still deriving the key (seconds with the real settings).
        real_derive = crypto.derive_key
        blob_before = self.path.read_bytes()
        calls = []

        def derive_then_save(password, kdf):
            key = real_derive(password, kdf)
            if not calls:
                calls.append(1)
                other = Vault(self.path, bytearray(key), kdf, json.loads(crypto.decrypt_vault(blob_before, key)))
                other.add_entry(Entry(title="Saved meanwhile"))
            return key

        with mock.patch.object(storage.crypto, "derive_key", side_effect=derive_then_save):
            vault = Vault.unlock(self.path, MASTER)
        self.assertNotIn("Saved meanwhile", [e.title for e in vault.entries])  # read before the save...
        self.assertTrue(vault.changed_on_disk())  # ...so the file counts as changed
        vault.add_entry(Entry(title="Added after"))
        self.assertEqual(self.titles(), {"Shared", "Saved meanwhile", "Added after"})

    def test_same_time_and_size_still_counts_as_changed(self):
        # FAT32 keeps file times to 2 seconds: a second save can have the same time and size.
        vault = self.open()
        st = self.path.stat()
        document = json.loads(self.path.read_bytes())
        nonce = document["nonce"]
        document["nonce"] = nonce[:-4] + ("AAAA" if not nonce.endswith("AAAA") else "BBBB")
        self.path.write_bytes(json.dumps(document, indent=2).encode())
        os.utime(self.path, ns=(st.st_atime_ns, st.st_mtime_ns))
        self.assertEqual(self.path.stat().st_size, st.st_size)
        self.assertTrue(vault.changed_on_disk())

    def test_a_file_from_a_newer_version_is_never_saved_over(self):
        vault, newer = self.open(), self.open()
        key = newer.key_copy()
        payload = {"format": storage.PAYLOAD_FORMAT, "version": storage.PAYLOAD_VERSION + 1, "settings": {},
                   "entries": [], "new_feature": "kept"}
        self.path.write_bytes(crypto.encrypt_vault(json.dumps(payload).encode(), key, newer._kdf))
        with self.assertRaises(crypto.VaultFormatError):
            vault.reload_if_changed()
        with self.assertRaises(crypto.VaultFormatError):
            vault.add_entry(Entry(title="x"))
        self.assertEqual(json.loads(crypto.decrypt_vault(self.path.read_bytes(), key))["new_feature"], "kept")

    def test_editing_an_item_deleted_elsewhere_adds_it_back(self):
        app, other = self.open(), self.open()
        edited = copy.deepcopy(app.entries[0])
        other.delete_entry(edited.id)
        edited.set_password("pw-1")
        self.assertFalse(app.update_entry(edited))
        self.assertEqual([(e.title, e.password) for e in self.open().entries], [("Shared", "pw-1")])
        edited.notes = "again"
        self.assertTrue(app.update_entry(edited))

    def test_saving_settings_keeps_items_saved_elsewhere(self):
        app, other = self.open(), self.open()
        other.add_entry(Entry(title="Other"))
        app.settings["auto_lock_minutes"] = 9
        app.save()
        reopened = self.open()
        self.assertEqual(reopened.settings["auto_lock_minutes"], 9)
        self.assertEqual({e.title for e in reopened.entries}, {"Shared", "Other"})

    def test_saves_wait_for_each_other(self):
        app, helper = self.open(), self.open()
        started = threading.Event()

        def hold():
            with helper._exclusive():  # the helper is in the middle of a save
                started.set()
                time.sleep(0.6)
                helper.reload_if_changed()
                helper.entries.append(Entry(title="Helper's"))
                helper._write()

        thread = threading.Thread(target=hold)
        thread.start()
        started.wait(5)
        t0 = time.monotonic()
        app.add_entry(Entry(title="App's"))  # waits until the helper is done, then builds on its file
        self.assertGreater(time.monotonic() - t0, 0.3)
        thread.join()
        self.assertEqual(self.titles(), {"Shared", "Helper's", "App's"})

    def test_busy_file_gives_up_after_a_while(self):
        app, helper = self.open(), self.open()
        with mock.patch.object(storage, "LOCK_TIMEOUT_SECONDS", 0.2):
            with helper._exclusive():
                with self.assertRaises(storage.VaultBusyError):
                    app.add_entry(Entry(title="x"))
        self.assertEqual([e.title for e in app.entries], ["Shared"])
        app.add_entry(Entry(title="later"))  # the lock is free again
        self.assertEqual(self.titles(), {"Shared", "later"})

    def test_no_temp_files_are_left(self):
        vault = self.open()
        for i in range(3):
            vault.add_entry(Entry(title=f"e{i}"))
        leftovers = [p.name for p in Path(self.tmp.name).iterdir() if p.name.endswith(".tmp")]
        self.assertEqual(leftovers, [])

    def test_master_password_changed_elsewhere(self):
        app, other = self.open(), self.open()
        other.change_master_password(MASTER, "another long master passphrase!", kdf_params=FAST_KDF)
        with self.assertRaises(storage.VaultKeyChangedError):
            app.change_master_password(MASTER, "a third master passphrase here!", kdf_params=FAST_KDF)
        with self.assertRaises(crypto.WrongPasswordError):  # what the app and the helper catch
            app.reload_if_changed()
        self.assertEqual(len(Vault.unlock(self.path, "another long master passphrase!").entries), 1)


if __name__ == "__main__":
    unittest.main()
