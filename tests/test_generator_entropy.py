import string
import unittest

from pwvault import entropy
from pwvault.generator import (AMBIGUOUS, MAX_LENGTH, MIN_LENGTH, GeneratorOptions, generate_password,
                               generator_entropy_bits)
from pwvault.models import Entry


class GeneratorTests(unittest.TestCase):
    def test_length_bounds(self):
        for length in (MIN_LENGTH, 20, 37, MAX_LENGTH):
            self.assertEqual(len(generate_password(GeneratorOptions(length=length))), length)
        for bad in (MIN_LENGTH - 1, MAX_LENGTH + 1, 0):
            with self.assertRaises(ValueError):
                generate_password(GeneratorOptions(length=bad))

    def test_every_selected_class_present(self):
        for _ in range(200):
            pw = generate_password(GeneratorOptions(length=15))
            self.assertTrue(any(c in string.ascii_lowercase for c in pw))
            self.assertTrue(any(c in string.ascii_uppercase for c in pw))
            self.assertTrue(any(c in string.digits for c in pw))
            self.assertTrue(any(not c.isalnum() for c in pw))

    def test_options_respected(self):
        pw = generate_password(GeneratorOptions(length=64, uppercase=False, symbols=False, exclude_ambiguous=True))
        self.assertTrue(all(c in string.ascii_lowercase + string.digits for c in pw))
        self.assertFalse(set(pw) & AMBIGUOUS)
        with self.assertRaises(ValueError):
            generate_password(GeneratorOptions(lowercase=False, uppercase=False, digits=False, symbols=False))

    def test_overrides_do_not_mutate_caller(self):
        opts = GeneratorOptions(length=20)
        generate_password(opts, length=30)
        self.assertEqual(opts.length, 20)

    def test_randomness(self):
        self.assertEqual(len({generate_password() for _ in range(500)}), 500)

    def test_entropy_bits(self):
        # 26 lowercase letters, 20 chars -> 20 * log2(26) ~= 94.0 bits
        opts = GeneratorOptions(length=20, uppercase=False, digits=False, symbols=False)
        self.assertAlmostEqual(generator_entropy_bits(opts), 94.0, delta=0.1)


class EntropyTests(unittest.TestCase):
    def rating(self, pw, inputs=()):
        return entropy.analyze_password(pw, inputs).rating

    def test_naive_entropy(self):
        self.assertEqual(entropy.naive_entropy(""), 0)
        self.assertAlmostEqual(entropy.naive_entropy("abcdefgh"), 8 * 4.7004, places=2)  # 26 pool
        self.assertEqual(entropy.pool_size("aA1!"), 26 + 26 + 10 + 33)

    def test_weak_passwords(self):
        for pw in ("password", "123456", "qwerty123", "P@ssw0rd2024!", "Summer2019", "aaaaaaaaaaaaaaaa",
                   "abcabcabcabc", "iloveyou", "1qaz2wsx", "zxcvbnm1234", "abcdefghijk"):
            report = entropy.analyze_password(pw)
            self.assertLessEqual(report.score, 1, f"{pw!r} rated {report.rating} ({report.effective_bits:.1f})")
            self.assertLess(report.effective_bits, report.naive_bits)

    def test_personal_info_lowers_score(self):
        plain = entropy.analyze_password("jsmithrocks")
        personal = entropy.analyze_password("jsmithrocks", ["jsmith"])
        self.assertLess(personal.effective_bits, plain.effective_bits)
        self.assertIn("personal info", {p.kind for p in personal.patterns})

    def test_strong_passwords(self):
        self.assertEqual(self.rating("xK9#mQ2$vL7!pR4wZ8"), "Very Strong")
        for _ in range(50):
            report = entropy.analyze_password(generate_password(GeneratorOptions(length=15)))
            self.assertGreaterEqual(report.score, 3, report)

    def test_ratings_monotonic(self):
        self.assertEqual(entropy.rating_for_bits(0)[1], "Very Weak")
        self.assertEqual(entropy.rating_for_bits(30)[1], "Weak")
        self.assertEqual(entropy.rating_for_bits(50)[1], "Fair")
        self.assertEqual(entropy.rating_for_bits(70)[1], "Strong")
        self.assertEqual(entropy.rating_for_bits(128)[1], "Very Strong")

    def test_crack_time_text(self):
        self.assertEqual(entropy.crack_time(10, entropy.OFFLINE_GUESSES_PER_SECOND), "less than a second")
        self.assertEqual(entropy.crack_time(63.6, entropy.OFFLINE_GUESSES_PER_SECOND), "22 years")
        self.assertEqual(entropy.crack_time(200, entropy.OFFLINE_GUESSES_PER_SECOND),
                         "longer than the age of the universe")

    def test_long_and_unicode_passwords(self):
        report = entropy.analyze_password("Ünïcödé-パスワード-" * 20)
        self.assertGreater(report.effective_bits, 0)
        self.assertIn("unicode", report.char_classes)

    def test_audit(self):
        entries = [
            Entry(title="A", password="password1"),
            Entry(title="B", password="password1"),
            Entry(title="C", password=generate_password()),
            Entry(title="Note", item_type="note", notes="no password"),
        ]
        audit = entropy.audit_entries(entries)
        self.assertEqual(len(audit.items), 3)
        self.assertEqual(audit.without_password, 1)
        self.assertEqual(audit.reused_entries, 2)
        self.assertEqual(audit.reused_passwords, 1)
        self.assertEqual(audit.health_score, 33)
        reused = next(i for i in audit.items if i.title == "A")
        self.assertTrue(reused.needs_attention)
        self.assertIn("Reused in 1 other item", reused.issues)


if __name__ == "__main__":
    unittest.main()
