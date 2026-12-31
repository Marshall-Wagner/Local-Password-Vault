import math
import tempfile
import tkinter as tk
import unittest
from pathlib import Path
from unittest import mock

from pwvault import appconfig, cracktime, entropy
from tests.tk_cleanup import destroy_root


class CheckerLogicTests(unittest.TestCase):
    def test_uncached_analysis_leaves_nothing_behind(self):
        entropy.clear_cache()
        report = entropy.analyze_password_uncached("Checker-Typed-Secret-123", ["checker"])
        self.assertEqual(entropy._analyze.cache_info().currsize, 0)
        self.assertEqual(report, entropy.analyze_password("Checker-Typed-Secret-123", ["checker"]))
        entropy.clear_cache()

    def test_personal_words_detection(self):
        words = entropy.user_inputs_for(title="https://www.github.com/login smith88")
        self.assertIn("github", words)
        self.assertIn("smith", words)  # letters split from digits
        self.assertNotIn("www", words)
        self.assertEqual(entropy.personal_words_in("Github2024!", words), ["github"])
        self.assertEqual(entropy.personal_words_in("G1thub-rocks", words), ["github"])  # leetspeak
        self.assertEqual(entropy.personal_words_in("buhtig99", words), ["github"])  # reversed
        self.assertEqual(entropy.personal_words_in("Smith1988!", words), ["smith"])
        self.assertEqual(entropy.personal_words_in("correct-horse-battery", words), [])

    def test_vault_estimate(self):
        est = cracktime.vault_estimate(60, 30, seconds_per_guess=0.5)  # this PC: 2 guesses/s (measured)
        self.assertAlmostEqual(est[("pc", "brute")], math.log10(2 ** 59 / 2))
        self.assertAlmostEqual(est[("pc", "smart")], math.log10(2 ** 29 / 2))
        home = cracktime.guesses_per_second("home", "argon2id")
        self.assertAlmostEqual(est[("home", "brute")], math.log10(2 ** 59 / home))
        # The rig (8 x RTX 5090) guesses faster than one RTX 4060, so it takes less time.
        self.assertLess(est[("rig", "brute")], est[("home", "brute")])
        self.assertEqual({row for row, _ in est}, {"pc", "home", "rig"})

    def test_argon2id_bandwidth_model(self):
        bytes_per_guess = cracktime.ARGON2_BYTES_PER_GUESS
        self.assertEqual(bytes_per_guess, 256 * 1024 * 1024 * 4 * 3)  # 256 MiB x 4 passes x 3 (2 reads + 1 write)
        rtx4090 = cracktime.get_hardware("rtx4090")
        self.assertAlmostEqual(rtx4090.rate("argon2id"), 1008e9 / bytes_per_guess)
        self.assertFalse(rtx4090.measured("argon2id"))
        self.assertEqual(rtx4090.rate_source("argon2id"), "estimated from memory bandwidth")
        self.assertAlmostEqual(cracktime.guesses_per_second("rig", "argon2id"),
                               8 * cracktime.guesses_per_second("gaming", "argon2id"))
        # Memory-hard: the Radeon VII's 1 TB/s HBM2 beats the RTX 3090 here, unlike for MD5.
        self.assertGreater(cracktime.guesses_per_second("radeon7", "argon2id"),
                           cracktime.guesses_per_second("rtx3090", "argon2id"))
        self.assertLess(cracktime.guesses_per_second("radeon7", "md5"),
                        cracktime.guesses_per_second("rtx3090", "md5"))
        # Every hardware profile has an Argon2id estimate in the table.
        for h in cracktime.all_hardware():
            self.assertGreater(h.rate("argon2id"), 0)

    def test_measure_vault_guess(self):
        seconds = cracktime.measure_vault_guess_seconds()
        self.assertGreater(seconds, 0)
        self.assertEqual(cracktime.vault_guess_seconds(), seconds)  # measured once, then cached


class CheckerWindowTests(unittest.TestCase):
    """The checker opens from the launch screen with no vault and keeps nothing."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        patcher = mock.patch.object(appconfig, "CONFIG_PATH", Path(self.tmp.name) / "config.json")
        patcher.start()
        self.addCleanup(patcher.stop)
        from pwvault.gui.app import VaultApp

        self.root = tk.Tk()
        self.root.withdraw()
        self.vault_path = Path(self.tmp.name) / "never-created.lpv"
        self.app = VaultApp(self.root, self.vault_path)

    def tearDown(self):
        destroy_root(self.root)
        self.tmp.cleanup()

    def test_checker_without_vault(self):
        from pwvault.gui.dialogs import PasswordCheckerDialog

        entropy.clear_cache()
        dialog = PasswordCheckerDialog(self.root, self.app, "Summer2019!")
        dialog._update()
        self.assertEqual(dialog.stats["rating"].cget("text"), "Very Weak")
        self.assertIn("11 characters", dialog.stats["length"].cget("text"))
        self.assertIn("Year", dialog.analysis.get("1.0", "end"))
        self.assertNotEqual(dialog.panel.average_label.cget("text"), "-")
        cracktime.measure_vault_guess_seconds()
        dialog._update_vault()
        self.assertNotEqual(dialog.vault_cells[("pc", "smart")].cget("text"), "-")

        dialog.password.set("")
        dialog._update()
        self.assertEqual(dialog.stats["rating"].cget("text"), "-")
        self.assertEqual(dialog.panel.average_label.cget("text"), "-")

        # A random password: no patterns, so the smart attacker is no faster - and the UI says so.
        dialog.password.set("5~OqQjLyu[x;n}V=6Q,+A*C1")
        dialog._update()
        dialog._update_vault()
        panel = dialog.panel
        self.assertIn("same as brute force", panel.detail_labels["smart"].cget("text"))
        self.assertEqual(dialog.vault_cells[("pc", "smart")].cget("text"), "same as brute force")
        self.assertIn("no guessable patterns", dialog.stats["effective"].cget("text"))
        # ...and a patterned one shows the (much faster) smart-attacker time.
        dialog.password.set("Summer2019!")
        dialog._update()
        self.assertNotIn("same as", panel.detail_labels["smart"].cget("text"))
        # Only the chosen hardware/protection is shown: picking Argon2id changes the one result shown.
        md5_average = panel.average_label.cget("text")
        panel.scheme.set(next(label for label in panel.scheme_labels if label.startswith("Argon2id")))
        panel.update_results()
        self.assertNotEqual(panel.average_label.cget("text"), md5_average)
        self.assertIn("memory bandwidth", panel.rate_label.cget("text"))
        self.assertFalse(hasattr(panel, "tree"))  # no all-hardware comparison table

        # Site / username field: always gives visible feedback.
        dialog.password.set("")
        dialog.context.set("")
        dialog._update()
        self.assertIn("Optional", dialog.context_status.cget("text"))
        dialog.context.set("www.github.com")
        dialog._update()
        self.assertIn('"github"', dialog.context_status.cget("text"))  # waiting for a password
        dialog.password.set("Github2024!")
        dialog._update()
        self.assertEqual(str(dialog.context_status.cget("style")), "Danger.TLabel")
        self.assertIn('contains "github"', dialog.context_status.cget("text"))
        self.assertIn("Contains the site name or username", dialog.analysis.get("1.0", "end"))
        weak = dialog.report.effective_bits
        dialog.password.set("Velvet-Orbit-Mango-77")
        dialog._update()
        self.assertEqual(str(dialog.context_status.cget("style")), "Success.TLabel")
        self.assertIn("doesn't contain", dialog.context_status.cget("text"))
        dialog.context.set("")
        dialog.password.set("Github2024!")
        dialog._update()
        self.assertGreater(dialog.report.effective_bits, weak)  # without the site it isn't penalised

        dialog.password.set("another typed secret")
        dialog._update()
        password_var = dialog.password
        dialog.destroy()
        self.assertEqual(password_var.get(), "")  # wiped on close
        self.assertEqual(entropy._analyze.cache_info().currsize, 0)  # nothing cached
        self.assertFalse(self.vault_path.exists())  # never needed a vault
        self.assertFalse(self.app.unlocked)


if __name__ == "__main__":
    unittest.main()
