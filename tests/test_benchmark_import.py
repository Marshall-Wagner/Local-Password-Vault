import unittest

from pwvault import cracktime as c

# Shape of `hashcat -b` output (hashcat 6.x); the numbers are made up for the test.
HASHCAT_6 = """hashcat (v6.2.6) starting in benchmark mode

CUDA API (CUDA 12.4)
====================
* Device #1: NVIDIA GeForce RTX 3080, 9086/10239 MB, 68MCU

OpenCL API (OpenCL 3.0 CUDA 12.4.89) - Platform #1 [NVIDIA Corporation]
========================================================================
* Device #2: NVIDIA GeForce RTX 3080, skipped

-------------------
* Hash-Mode 0 (MD5)
-------------------

Speed.#1.........: 50000.0 MH/s (41.06ms) @ Accel:128 Loops:1024 Thr:256 Vec:8

-------------------------
* Hash-Mode 1400 (SHA2-256)
-------------------------

Speed.#1.........:  7000.0 MH/s (58.82ms) @ Accel:32 Loops:1024 Thr:512 Vec:1

---------------------------------------------------------
* Hash-Mode 10900 (PBKDF2-HMAC-SHA256) [Iterations: 999]
---------------------------------------------------------

Speed.#1.........:  3000.0 kH/s (64.12ms) @ Accel:8 Loops:999 Thr:1024 Vec:1

----------------------------------------------------------------
* Hash-Mode 3200 (bcrypt $2*$, Blowfish (Unix)) [Iterations: 32]
----------------------------------------------------------------

Speed.#1.........:    64000 H/s (49.10ms) @ Accel:8 Loops:32 Thr:16 Vec:1

Started: Thu Dec  4 12:00:00 2026
Stopped: Thu Dec  4 12:03:00 2026
"""

# Older hashcat 5.x layout, two GPUs plus a total line.
HASHCAT_5 = """* Device #1: GeForce GTX 1080, 2048/8192 MB allocatable, 20MCU
* Device #2: GeForce GTX 1080, 2048/8192 MB allocatable, 20MCU

Hashmode: 0 - MD5

Speed.#1.........: 24000.0 MH/s (82.53ms) @ Accel:128 Loops:1024 Thr:256 Vec:1
Speed.#2.........: 24000.0 MH/s (82.53ms) @ Accel:128 Loops:1024 Thr:256 Vec:1
Speed.#*.........: 48000.0 MH/s

Hashmode: 3200 - bcrypt $2*$, Blowfish (Unix) (Iterations: 32)

Speed.#1.........:    13000 H/s (89.11ms) @ Accel:16 Loops:8 Thr:8 Vec:1
Speed.#2.........:    13000 H/s (89.11ms) @ Accel:16 Loops:8 Thr:8 Vec:1
"""


class BenchmarkImportTests(unittest.TestCase):
    def tearDown(self):
        c.set_custom_hardware([])

    def test_parse_hashcat_6(self):
        result = c.parse_hashcat_benchmark(HASHCAT_6)
        self.assertEqual(result.device, "NVIDIA GeForce RTX 3080")
        self.assertAlmostEqual(result.rates["md5"], 50e9)
        self.assertAlmostEqual(result.rates["sha256"], 7e9)
        # Rescaled from hashcat's benchmark settings to the settings websites use.
        self.assertAlmostEqual(result.rates["pbkdf2"], 3e6 * 999 / 600_000)
        self.assertAlmostEqual(result.rates["bcrypt"], 64_000 * 32 / 1024)
        self.assertEqual(result.measured[3200], 64_000)
        # All four benchmarked types were measured; only Argon2id (not benchmarkable) is estimated,
        # from the recognised card's memory bandwidth.
        self.assertFalse(any(n.startswith("Not in the benchmark") for n in result.notes))
        self.assertTrue(any("760 GB/s" in n for n in result.notes))
        hw = c.make_custom_hardware("Mine", result.rates, device=result.device)
        self.assertEqual(hw.rate_source("argon2id"), "estimated from memory bandwidth")
        self.assertAlmostEqual(hw.rate("argon2id"), 760e9 / c.ARGON2_BYTES_PER_GUESS)

    def test_device_recognition(self):
        self.assertEqual(c.bandwidth_for_device("NVIDIA GeForce RTX 3080"), ("rtx 3080", 760))
        self.assertEqual(c.bandwidth_for_device("NVIDIA GeForce RTX 3080 Ti"), ("rtx 3080 ti", 912))
        self.assertEqual(c.bandwidth_for_device("My PC (NVIDIA GeForce RTX 4080 SUPER)"), ("rtx 4080 super", 736))
        self.assertIsNone(c.bandwidth_for_device("Some Unknown GPU 9000"))
        self.assertIsNone(c.bandwidth_for_device(""))

    def test_parse_hashcat_5_multi_gpu(self):
        result = c.parse_hashcat_benchmark(HASHCAT_5)
        self.assertEqual(result.device, "GeForce GTX 1080")
        self.assertAlmostEqual(result.rates["md5"], 48e9)  # uses the Speed.#* total
        self.assertAlmostEqual(result.rates["bcrypt"], 26_000 * 32 / 1024)  # sums both devices
        self.assertTrue(any("estimated" in n for n in result.notes))  # SHA-256/PBKDF2 missing

    def test_garbage_input(self):
        result = c.parse_hashcat_benchmark("hello world\nSpeed.#1: lots")
        self.assertEqual(result.rates, {})
        self.assertEqual(result.device, "")

    def test_custom_hardware_profile(self):
        result = c.parse_hashcat_benchmark(HASHCAT_6)
        hw = c.make_custom_hardware("My PC (RTX 3080)", result.rates)
        c.add_custom_hardware(hw)
        self.assertIn(hw, c.all_hardware())
        self.assertAlmostEqual(c.guesses_per_second(hw.key, "md5"), 50e9)
        self.assertAlmostEqual(c.guesses_per_second(hw.key, "bcrypt"), 2000)
        e = c.estimate(50, 50, hw.key, "md5")
        self.assertEqual(e.hardware.label, "My PC (RTX 3080)")

    def test_missing_schemes_are_estimated_from_measured_ones(self):
        hw = c.make_custom_hardware("Partial", {"md5": 82.05e9})  # half an RTX 4090
        self.assertAlmostEqual(hw.factor, 0.5)
        c.add_custom_hardware(hw)
        self.assertAlmostEqual(c.guesses_per_second(hw.key, "sha256"), 21.8e9 * 0.5)

    def test_config_round_trip_and_validation(self):
        c.add_custom_hardware(c.make_custom_hardware("Laptop", {"md5": 1e10, "bcrypt": 500}))
        saved = c.custom_hardware_config()
        c.set_custom_hardware(saved + [{"name": "bad", "rates": {"md5": -1}}, "junk", {"rates": "x"}])
        labels = [h.label for h in c.all_hardware() if h.custom]
        self.assertEqual(labels, ["Laptop"])
        c.remove_custom_hardware(c.all_hardware()[-1].key)
        self.assertFalse(any(h.custom for h in c.all_hardware()))
        with self.assertRaises(ValueError):
            c.make_custom_hardware("empty", {})


if __name__ == "__main__":
    unittest.main()
