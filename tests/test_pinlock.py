import json
import sys
import tempfile
import tkinter as tk
import unittest
from pathlib import Path
from unittest import mock

from pwvault import appconfig, crypto, pinlock
from pwvault.models import Entry
from pwvault.storage import Vault
from tests.tk_cleanup import destroy_root

FAST_KDF = {"memory_cost": 1024, "iterations": 1, "lanes": 1}


class PinLogicTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        patcher = mock.patch.object(appconfig, "CONFIG_PATH", Path(self.tmp.name) / "config.json")
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "v.lpv"

    def test_pin_rules(self):
        for bad in ("", "123", "1234567", "12a4", "１２３４", "0000", "1234", "4321", "123456", "987654", "8901"):
            self.assertIsNotNone(pinlock.pin_problem(bad), bad)
        for good in ("2580", "13579", "740913"):
            self.assertIsNone(pinlock.pin_problem(good), good)
        self.assertIsNotNone(pinlock.pin_problem("2580", "2581"))

    def test_unlock_with_pin_and_attempt_limit(self):
        key = bytearray(range(32))
        lock = pinlock.PinLock.create("2580", key, self.path)
        self.assertEqual(lock.open("2580"), key)
        for left in (4, 3, 2, 1):
            with self.assertRaises(pinlock.WrongPinError) as ctx:
                lock.open("1397")
            self.assertEqual(ctx.exception.attempts_left, left)
        with self.assertRaises(pinlock.PinLockedOutError):
            lock.open("1397")  # 5th wrong PIN
        with self.assertRaises(pinlock.PinLockedOutError):
            lock.open("2580")  # the right PIN no longer helps: the master password is needed
        self.assertFalse(lock.matches(self.path))

    def test_key_is_not_kept_in_plain(self):
        key = bytes(range(32))
        lock = pinlock.PinLock.create("2580", key, self.path)
        self.assertNotIn(key, lock.wrapped)
        self.assertTrue(lock.matches(self.path))
        self.assertFalse(lock.matches(Path(self.tmp.name) / "other.lpv"))

    def test_sealed_pin(self):
        key, other = bytes(32), bytes([1] * 32)
        sealed4, sealed6 = pinlock.seal_pin("2580", key), pinlock.seal_pin("740913", key)
        self.assertEqual(len(sealed4["data"]), len(sealed6["data"]))  # length of the PIN isn't revealed
        self.assertEqual(pinlock.unseal_pin(sealed4, key), "2580")
        self.assertEqual(pinlock.unseal_pin(sealed6, key), "740913")
        self.assertIsNone(pinlock.unseal_pin(sealed4, other))
        self.assertIsNone(pinlock.unseal_pin({"nonce": "!!", "data": ""}, key))
        self.assertIsNone(pinlock.unseal_pin(None, key))

    def test_config_storage_holds_no_plain_pin(self):
        pinlock.save_sealed(self.path, pinlock.seal_pin("2580", bytes(32)))
        self.assertIsNotNone(pinlock.load_sealed(self.path))
        if sys.platform == "win32":  # Windows paths ignore case; Linux ones don't
            self.assertIsNotNone(pinlock.load_sealed(str(self.path).upper()))
        else:
            self.assertIsNone(pinlock.load_sealed(str(self.path).upper()))
        self.assertNotIn("2580", appconfig.CONFIG_PATH.read_text(encoding="utf-8"))
        pinlock.forget(self.path)
        self.assertIsNone(pinlock.load_sealed(self.path))

    def test_vault_unlock_with_key(self):
        vault = Vault.create(self.path, "Correct-Horse-Battery-42", kdf_params=FAST_KDF)
        vault.add_entry(Entry(title="Site", password="pw"))
        key = vault.key_copy()
        vault.lock()
        reopened = Vault.unlock_with_key(self.path, key)
        self.assertEqual([e.title for e in reopened.entries], ["Site"])
        reopened.change_master_password("Correct-Horse-Battery-42", "Another-Long-Passphrase-77", FAST_KDF)
        with self.assertRaises(crypto.WrongPasswordError):  # the old key no longer fits
            Vault.unlock_with_key(self.path, key)


class PinUnlockWindowTests(unittest.TestCase):
    """Lock -> PIN screen -> unlock, wrong PINs, and the master-password fallback."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        patcher = mock.patch.object(appconfig, "CONFIG_PATH", Path(self.tmp.name) / "config.json")
        patcher.start()
        self.addCleanup(patcher.stop)
        from pwvault.gui import app as app_module

        self.app_module = app_module
        self.root = tk.Tk()
        self.root.withdraw()
        self.path = Path(self.tmp.name) / "v.lpv"
        vault = Vault.create(self.path, "Correct-Horse-Battery-42", kdf_params=FAST_KDF)
        vault.add_entry(Entry(title="Site", password="pw"))
        self.app = app_module.VaultApp(self.root, self.path)
        self.app.on_unlocked(vault)

    def tearDown(self):
        destroy_root(self.root)
        self.tmp.cleanup()

    def test_pin_flow(self):
        app, m = self.app, self.app_module
        self.assertFalse(app.pin_enabled)
        app.lock()
        self.assertIsInstance(app._frame, m.UnlockFrame)  # no PIN yet: master password

        app.show_unlock()
        app._frame.pw_var.set("Correct-Horse-Battery-42")
        app.on_unlocked(Vault.unlock(self.path, "Correct-Horse-Battery-42"))
        app.set_pin("2580")
        self.assertTrue(app.pin_enabled)
        config = json.loads(appconfig.CONFIG_PATH.read_text(encoding="utf-8"))
        self.assertNotIn("2580", json.dumps(config))

        app.lock("Locked automatically.")
        self.assertIsInstance(app._frame, m.PinUnlockFrame)
        frame = app._frame
        frame.pin_var.set("1397")
        frame._unlock()
        self.assertFalse(app.unlocked)
        self.assertIn("4 attempts left", frame.status.cget("text"))
        frame.pin_var.set("2580")
        frame._unlock()
        self.assertTrue(app.unlocked)
        self.assertEqual([e.title for e in app.vault.entries], ["Site"])

        # "Use master password instead" is always available.
        app.lock()
        app.show_unlock(master=True)
        self.assertIsInstance(app._frame, m.UnlockFrame)

        # Restarting the app: the PIN is set up again only after a master-password unlock.
        app.forget_pin_session()
        app.show_unlock()
        self.assertIsInstance(app._frame, m.UnlockFrame)
        app.on_unlocked(Vault.unlock(self.path, "Correct-Horse-Battery-42"))
        self.assertIsNotNone(app.pin_lock)
        app.lock()
        self.assertIsInstance(app._frame, m.PinUnlockFrame)

        # Five wrong PINs -> master password.
        for _ in range(5):
            app._frame.pin_var.set("1397")
            app._frame._unlock()
        self.assertIsInstance(app._frame, m.UnlockFrame)
        self.assertIn("Too many wrong PINs", app._frame.status.cget("text"))
        self.assertIsNone(app.pin_lock)

    def test_master_password_changed_elsewhere_turns_pin_off(self):
        app, m = self.app, self.app_module
        app.set_pin("2580")
        app.vault.change_master_password("Correct-Horse-Battery-42", "Another-Long-Passphrase-77", FAST_KDF)
        # The PIN was sealed with the old key: after the next master unlock it is turned off, with a notice.
        app.lock()
        app.forget_pin_session()
        app.on_unlocked(Vault.unlock(self.path, "Another-Long-Passphrase-77"))
        self.assertFalse(app.pin_enabled)
        self.assertIn("PIN unlock was turned off", app._frame.status.cget("text"))

    def test_change_master_via_app_reseals_pin(self):
        app, m = self.app, self.app_module
        app.set_pin("2580")
        with mock.patch.object(m, "ChangeMasterDialog") as dialog, mock.patch.object(app, "info"):
            dialog.return_value.show.return_value = ("Correct-Horse-Battery-42", "Another-Long-Passphrase-77")
            app._frame.change_master()
        self.assertTrue(app.pin_enabled)
        app.lock()
        self.assertIsInstance(app._frame, m.PinUnlockFrame)
        app._frame.pin_var.set("2580")
        app._frame._unlock()
        self.assertTrue(app.unlocked)


if __name__ == "__main__":
    unittest.main()
