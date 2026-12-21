import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from pwvault import appconfig


class AppConfigTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        patcher = mock.patch.object(appconfig, "CONFIG_PATH", self.dir / "cfg" / "config.json")
        patcher.start()
        self.addCleanup(patcher.stop)

    def tearDown(self):
        self.tmp.cleanup()

    def test_source_default_is_project_data_folder(self):
        self.assertEqual(appconfig.default_vault_path(), appconfig.PROJECT_ROOT / "data" / "vault.lpv")

    def test_frozen_default_is_next_to_exe(self):
        exe = self.dir / "Local Password Vault.exe"
        with mock.patch.object(sys, "frozen", True, create=True), mock.patch.object(sys, "executable", str(exe)):
            self.assertTrue(appconfig.is_frozen())
            self.assertEqual(appconfig.default_vault_path(), self.dir.resolve() / "data" / "vault.lpv")

    def test_unwritable_exe_folder_falls_back_to_appdata(self):
        with mock.patch.object(appconfig, "_writable", return_value=False):
            self.assertEqual(appconfig.default_vault_path(), appconfig.user_data_dir() / "vault.lpv")

    def test_remember_last_vault(self):
        self.assertIsNone(appconfig.remembered_vault())
        vault = self.dir / "my.lpv"
        vault.write_bytes(b"x")
        appconfig.remember_vault(vault)
        self.assertEqual(appconfig.remembered_vault(), vault.resolve())
        self.assertEqual(appconfig.initial_vault_path(None), vault.resolve())
        # An explicit --vault always wins.
        other = self.dir / "other.lpv"
        self.assertEqual(appconfig.initial_vault_path(other), other)
        # A remembered vault that no longer exists is ignored.
        vault.unlink()
        self.assertIsNone(appconfig.remembered_vault())
        self.assertEqual(appconfig.initial_vault_path(None), appconfig.default_vault_path())

    def test_self_test_passes(self):
        from pwvault.__main__ import self_test

        self.assertEqual(self_test(), 0)

    def test_corrupt_config_is_ignored(self):
        appconfig.CONFIG_PATH.parent.mkdir(parents=True)
        appconfig.CONFIG_PATH.write_text("not json{")
        self.assertEqual(appconfig.load_config(), {})
        self.assertIsNone(appconfig.remembered_vault())


if __name__ == "__main__":
    unittest.main()
