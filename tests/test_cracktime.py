import math
import unittest

from pwvault import cracktime as c
from pwvault.entropy import analyze_password


class CrackTimeTests(unittest.TestCase):
    def test_rates_follow_benchmarks(self):
        # Setups: average home PC = RTX 4060 (2023); high-end / rig / cluster = RTX 5090 (2025).
        self.assertAlmostEqual(c.guesses_per_second("home", "md5") / 1e9, 29.65, delta=0.01)
        self.assertAlmostEqual(c.guesses_per_second("gaming", "md5"), 218.0e9)
        self.assertAlmostEqual(c.guesses_per_second("rig", "md5"), 8 * 218.0e9)
        self.assertAlmostEqual(c.guesses_per_second("cluster", "bcrypt"), 100 * 299_100 * 32 / 1024)
        self.assertAlmostEqual(c.guesses_per_second("rtx4090", "md5"), 164.1e9)
        self.assertAlmostEqual(c.guesses_per_second("rtx4090", "bcrypt"), 184_000 / 32)  # cost 5 -> cost 10
        # Slow hashes are millions of times slower to guess than MD5.
        self.assertGreater(c.guesses_per_second("home", "md5") / c.guesses_per_second("home", "bcrypt"), 1e6)

    def test_requested_cards_with_years(self):
        cards = {h.label: h for h in c.HARDWARE if h.group == "card"}
        for label in ("GTX 1080 Ti (2017)", "Tesla V100 (2017)", "RTX 2080 Ti (2018)", "Radeon VII (2019)",
                      "RTX 3090 (2020)", "RTX 4090 (2022)", "RTX 5060 Ti (2025)"):
            self.assertIn(label, cards)
            self.assertTrue(cards[label].source)
        self.assertEqual([h.year for h in cards.values()], sorted(h.year for h in cards.values()))  # oldest first
        self.assertIn("RTX 4060, 2023", c.get_hardware("home").detail)
        self.assertIn("RTX 5090, 2025", c.get_hardware("gaming").detail)

    def test_per_card_conversion_and_estimates(self):
        v100 = c.get_hardware("v100")
        self.assertTrue(v100.measured("pbkdf2"))
        self.assertAlmostEqual(v100.rate("pbkdf2"), 2_907_250 * 999 / 600_000)  # 999 -> 600,000 rounds
        self.assertAlmostEqual(v100.rate("bcrypt"), 79_725 / 32)
        # RTX 5090's benchmark has no PBKDF2 figure: estimated from its own SHA-256 speed.
        r5090 = c.get_hardware("gaming")  # the high-end setup is one RTX 5090
        self.assertFalse(r5090.measured("pbkdf2"))
        expected = c.get_hardware("rtx4090").rate("pbkdf2") * 28.4597e9 / 21.8e9
        self.assertAlmostEqual(r5090.rate("pbkdf2"), expected)

    def test_average_is_half_of_worst_case(self):
        rate = 1e9
        self.assertAlmostEqual(10 ** c.log10_seconds(40, rate, average=False) / 10 ** c.log10_seconds(40, rate), 2.0)
        self.assertAlmostEqual(10 ** c.log10_seconds(40, rate), 2 ** 39 / rate)

    def test_known_example(self):
        # "password1": 9 chars from 36 symbols = 46.5 bits; 2^45.5 / 29.5e9 per s = ~29 minutes.
        r = analyze_password("password1")
        e = c.estimate(r.naive_bits, r.effective_bits, "home", "md5")
        self.assertEqual(e.average, "29 minutes")
        self.assertEqual(e.smart_average, "less than a second")

    def test_faster_hardware_is_faster(self):
        r = analyze_password("xK9#mQ2vL7!p")
        setups = [h for h in c.HARDWARE if h.group == "setup"]
        self.assertEqual([h.key for h in setups], ["home", "gaming", "rig", "cluster"])
        times = [c.estimate(r.naive_bits, r.effective_bits, h.key, "md5").log10_average for h in setups]
        self.assertEqual(times, sorted(times, reverse=True))

    def test_duration_formatting(self):
        cases = {0.4: "less than a second", 1: "1 second", 59.6: "1 minute", 3599: "1 hour", 7200: "2 hours",
                 3 * 86400: "3 days", 400 * 86400: "1.1 years", 5000 * c.SECONDS_PER_YEAR: "5,000 years",
                 3.4e6 * c.SECONDS_PER_YEAR: "3.4 million years", 2.5e13 * c.SECONDS_PER_YEAR: "25 trillion years"}
        for seconds, expected in cases.items():
            self.assertEqual(c.format_duration(math.log10(seconds)), expected, seconds)
        self.assertEqual(c.format_duration(17 + math.log10(1.3 * c.SECONDS_PER_YEAR)), "1.3 × 10¹⁷ years")

    def test_huge_passwords_do_not_overflow(self):
        bits = 64 * math.log2(95)  # longest generated password
        text = c.format_duration(c.log10_seconds(bits, c.guesses_per_second("cluster", "md5")))
        self.assertTrue(text.endswith("years") and "10" in text)
        self.assertTrue(c.older_than_universe(c.log10_seconds(bits, 1e15)))

    def test_scientific_and_rate_text(self):
        self.assertEqual(c.scientific(46.9), "7.9 × 10⁴⁶")
        self.assertEqual(c.scientific(math.log10(9.96e5)), "1.0 × 10⁶")
        self.assertEqual(c.format_rate(29.5e9), "29.5 billion")
        self.assertEqual(c.format_rate(5750), "5.75 thousand")


if __name__ == "__main__":
    unittest.main()
