"""Average time to brute-force a password on typical hardware.

A brute-force attacker tries every combination of the password's character set
and length; on average the right one turns up after trying **half** of them.
How fast they can try depends on two things:

* the hardware (graphics cards are what attackers use), and
* how the website stored the password. A fast hash such as MD5 can be guessed
  billions of times per second; a deliberately slow one such as bcrypt or
  PBKDF2 only thousands of times.

Speeds are per-card ``hashcat -b`` results from public benchmarks (see
``GPU_BENCHMARKS``; multi-card rigs are divided by the number of cards).
hashcat benchmarks bcrypt at cost 5 and PBKDF2-SHA256 at 999 rounds; websites
typically use cost 10 (32x the work) and 600,000 rounds (600x), so the speeds
are scaled to those. When a benchmark lacks a hash type it is estimated from
the same card's most similar measured one (PBKDF2-SHA256 from SHA-256, etc.).
Different hashcat versions (5.1-8.0) and setups were used, so treat the
numbers as estimates.

All arithmetic is done with logarithms, so even a 64-character password
(about 420 bits) can't overflow.
"""

from __future__ import annotations

import math
import re
import sys
from dataclasses import dataclass

from .crypto import DEFAULT_KDF_PARAMS

SECONDS_PER_YEAR = 31_556_952
AGE_OF_UNIVERSE_YEARS = 1.38e10
ONLINE_GUESSES_PER_SECOND = 10.0  # a login form that doesn't rate-limit
_LOG2 = math.log10(2)


@dataclass(frozen=True)
class HashScheme:
    key: str
    label: str
    detail: str
    rtx4090_rate: float  # guesses per second on one RTX 4090 (reference for estimates)
    short: str = ""  # table column heading


#: Argon2id (this vault's master-password protection) is memory-hard: every guess fills the
#: configured memory and passes over it several times, and each 1 KiB block step reads two blocks
#: and writes one. So each guess moves about 3 x memory x passes bytes through the GPU's memory,
#: and memory bandwidth sets the pace. Speeds below are bandwidth / bytes-per-guess - the best
#: case for the attacker (real implementations reach less), so the times err on the safe side.
ARGON2_MIB = DEFAULT_KDF_PARAMS["memory_cost"] // 1024
ARGON2_PASSES = DEFAULT_KDF_PARAMS["iterations"]
ARGON2_BYTES_PER_GUESS = DEFAULT_KDF_PARAMS["memory_cost"] * 1024 * ARGON2_PASSES * 3

#: Memory bandwidth in GB/s from the manufacturers' specifications.
GPU_MEMORY_BANDWIDTH = {
    "gtx1080ti": 484, "v100": 900, "rtx2080ti": 616, "radeon7": 1024, "rtx3090": 936,
    "rtx4090": 1008, "rtx4060": 272, "rtx5060ti": 448, "rtx5090": 1792,
}

#: Memory bandwidth (GB/s, manufacturer specs) used to recognise your own card from its benchmark,
#: so its Argon2id estimate is made the same way as the built-in cards'. Longest name match wins.
KNOWN_BANDWIDTH = {
    "gtx 1070": 256, "gtx 1080": 320, "gtx 1080 ti": 484, "rtx 2060": 336, "rtx 2070": 448, "rtx 2080": 448,
    "rtx 2080 ti": 616, "rtx 3060": 360, "rtx 3060 ti": 448, "rtx 3070": 448, "rtx 3070 ti": 608,
    "rtx 3080": 760, "rtx 3080 ti": 912, "rtx 3090": 936, "rtx 4060": 272, "rtx 4060 ti": 288,
    "rtx 4070": 504, "rtx 4070 ti": 504, "rtx 4080": 717, "rtx 4080 super": 736, "rtx 4090": 1008,
    "rtx 5060 ti": 448, "rtx 5070": 672, "rtx 5070 ti": 896, "rtx 5080": 960, "rtx 5090": 1792,
    "tesla v100": 900, "v100": 900, "radeon vii": 1024, "rx 6900 xt": 512, "rx 7900 xtx": 960,
}


def bandwidth_for_device(name: str) -> tuple[str, int] | None:
    """(model, GB/s) for a recognised graphics card name such as 'NVIDIA GeForce RTX 3080'."""
    lower = (name or "").lower()
    best = None
    for model, gbs in KNOWN_BANDWIDTH.items():
        if re.search(rf"(?<!\w){re.escape(model)}(?!\w)", lower) and (best is None or len(model) > len(best[0])):
            best = (model, gbs)
    return best


SCHEMES = (
    HashScheme("md5", "Fast hash (MD5)", "worst case - old or badly built websites", 164.1e9, "MD5"),
    HashScheme("sha256", "SHA-256", "a fast hash, slightly slower to guess than MD5", 21.8e9, "SHA-256"),
    HashScheme("pbkdf2", "PBKDF2-SHA256 (600,000 rounds)", "slow hash recommended by OWASP",
               8_865_700 * 999 / 600_000, "PBKDF2"),
    HashScheme("bcrypt", "bcrypt (cost 10)", "slow hash, common on modern websites", 184_000 / 32, "bcrypt"),
    HashScheme("argon2id", "Argon2id (this vault)",
               f"protects your vault's master password: {ARGON2_MIB} MiB, {ARGON2_PASSES} passes",
               1008e9 / ARGON2_BYTES_PER_GUESS, "Argon2id (vault)"),
)
_SCHEMES = {s.key: s for s in SCHEMES}

#: When a benchmark lacks a hash type, estimate it from the most similar one that was measured.
_PROXIES = {
    "pbkdf2": ("sha256", "md5", "bcrypt"),  # PBKDF2-SHA256 is built on SHA-256
    "sha256": ("md5", "pbkdf2", "bcrypt"),
    "md5": ("sha256", "pbkdf2", "bcrypt"),
    "bcrypt": ("md5", "sha256", "pbkdf2"),
    "argon2id": ("bcrypt", "pbkdf2", "md5"),  # only used when the memory bandwidth isn't known
}


def _factor_from_rates(rates: dict) -> float:
    """Average speed relative to an RTX 4090."""
    ratios = [rate / _SCHEMES[s].rtx4090_rate for s, rate in rates.items() if s in _SCHEMES and rate > 0]
    return sum(ratios) / len(ratios) if ratios else 1.0


@dataclass(frozen=True)
class Hardware:
    key: str
    label: str
    detail: str
    rates: dict  # measured guesses/second per scheme, at the settings websites use
    group: str = "card"  # "setup", "card" or "custom" (your own benchmark)
    year: int | None = None
    source: str = ""
    bandwidth: float = 0.0  # total memory bandwidth in bytes/second (0 = unknown)

    @property
    def custom(self) -> bool:
        return self.group == "custom"

    @property
    def factor(self) -> float:
        return _factor_from_rates(self.rates)

    def measured(self, scheme: str) -> bool:
        return bool(self.rates.get(scheme))

    def rate_source(self, scheme: str) -> str:
        if self.measured(scheme):
            return "your benchmark" if self.custom else "published benchmark"
        if scheme == "argon2id" and self.bandwidth:
            return "estimated from memory bandwidth"
        return "estimated from this hardware's other speeds"

    def rate(self, scheme: str) -> float:
        """Guesses/second: measured if available, else estimated (see rate_source)."""
        if self.rates.get(scheme):
            return self.rates[scheme]
        if scheme == "argon2id" and self.bandwidth:
            return self.bandwidth / ARGON2_BYTES_PER_GUESS
        for proxy in _PROXIES[scheme]:
            if self.rates.get(proxy):
                return _SCHEMES[scheme].rtx4090_rate * self.rates[proxy] / _SCHEMES[proxy].rtx4090_rate
        return _SCHEMES[scheme].rtx4090_rate * self.factor


#: Per-card `hashcat -b` speeds in guesses/second: MD5, SHA2-256, PBKDF2-HMAC-SHA256 (999 rounds),
#: bcrypt (cost 5). None = not in that benchmark (estimated from the card's other speeds).
GPU_BENCHMARKS = {
    # key: (name, year, md5, sha256, pbkdf2_999, bcrypt_cost5, source)
    "gtx1080ti": ("GTX 1080 Ti", 2017, 35.43e9, 4.3906e9, None, 33_100,
                  "hashcat 6.2.3, 10-card rig / 10 (onlinehashcrack.com)"),
    "v100": ("Tesla V100", 2017, 55.45e9, 7.6907e9, 2_907_250, 79_725,
             "hashcat 6.2.3, 4 cards / 4 (onlinehashcrack.com)"),
    "rtx2080ti": ("RTX 2080 Ti", 2018, 52.15e9, 7.0318e9, 2_703_300, 53_783,
                  "hashcat 6.2.3, 6 cards / 6 (onlinehashcrack.com)"),
    "radeon7": ("Radeon VII", 2019, 32.95e9, 4.9248e9, None, 24_139,
                "hashcat 5.1.0, 4 cards / 4 (gist.github.com/rarecoil)"),
    "rtx3090": ("RTX 3090", 2020, 71.29e9, 9.5429e9, None, 109_864,
                "hashcat 6.2.5, 14 cards / 14 (onlinehashcrack.com)"),
    "rtx4090": ("RTX 4090", 2022, 164.1e9, 21.8e9, 8_865_700, 184_000,
                "hashcat 6.2.6 and 8.0.0 (Chick3nman's gist, onlinehashcrack.com)"),
    "rtx4060": ("RTX 4060", 2023, 29.6464e9, None, None, 38_666,
                "hashcat 6.2.5/6.2.6 (GitHub gist, hashcat forum)"),
    "rtx5060ti": ("RTX 5060 Ti", 2025, 44.2173e9, 5.7e9, None, 53_777,
                  "hashcat 6.2.6 (GitHub gist, Medium)"),
    "rtx5090": ("RTX 5090", 2025, 218.0e9, 28.4597e9, None, 299_100, "hashcat 8.0.0 (onlinehashcrack.com)"),
}


def _benchmark_rates(card: str, cards: int = 1) -> dict:
    """Convert a GPU_BENCHMARKS row to guesses/second at the settings websites use."""
    _name, _year, md5, sha256, pbkdf2_999, bcrypt_cost5, _source = GPU_BENCHMARKS[card]
    rates = {}
    if md5:
        rates["md5"] = md5 * cards
    if sha256:
        rates["sha256"] = sha256 * cards
    if pbkdf2_999:
        rates["pbkdf2"] = pbkdf2_999 * 999 / 600_000 * cards  # 999 -> 600,000 rounds
    if bcrypt_cost5:
        rates["bcrypt"] = bcrypt_cost5 * 32 / 1024 * cards  # cost 5 (32) -> cost 10 (1,024 rounds)
    return rates


def _setup(key: str, label: str, detail: str, card: str, cards: int = 1) -> Hardware:
    _name, year, *_rest, source = GPU_BENCHMARKS[card]
    return Hardware(key, label, detail, _benchmark_rates(card, cards), "setup", year, source,
                    GPU_MEMORY_BANDWIDTH[card] * 1e9 * cards)


def _card(card: str) -> Hardware:
    name, year, *_rest, source = GPU_BENCHMARKS[card]
    return Hardware(card, f"{name} ({year})", "one card", _benchmark_rates(card), "card", year, source,
                    GPU_MEMORY_BANDWIDTH[card] * 1e9)


HARDWARE = (
    _setup("home", "Average home PC", "one mid-range graphics card (RTX 4060, 2023)", "rtx4060"),
    _setup("gaming", "High-end gaming PC", "one top graphics card (RTX 5090, 2025)", "rtx5090"),
    _setup("rig", "Password-cracking rig", "8 x RTX 5090", "rtx5090", 8),
    _setup("cluster", "Large cluster / rented cloud", "100 x RTX 5090", "rtx5090", 100),
    # Individual cards, oldest first (the RTX 4060 and 5090 are the two setups above).
    *(_card(key) for key in sorted((k for k in GPU_BENCHMARKS if k not in ("rtx4060", "rtx5090")),
                                   key=lambda k: (GPU_BENCHMARKS[k][1], GPU_BENCHMARKS[k][0]))),
)

DEFAULT_HARDWARE = "home"
DEFAULT_SCHEME = "md5"
_custom: list[Hardware] = []
MAX_CUSTOM_HARDWARE = 10


def all_hardware() -> tuple[Hardware, ...]:
    """Built-in setups and cards, followed by the ones added from your own benchmarks."""
    return HARDWARE + tuple(_custom)


def get_hardware(key: str) -> Hardware:
    for h in all_hardware():
        if h.key == key:
            return h
    raise KeyError(key)


def guesses_per_second(hardware: str, scheme: str) -> float:
    return get_hardware(hardware).rate(scheme)


# ============================================== your own hashcat benchmark
#: hashcat mode -> (scheme, iterations hashcat benchmarks by default, iterations we estimate for)
HASHCAT_MODES = {
    0: ("md5", 1, 1),
    1400: ("sha256", 1, 1),
    10900: ("pbkdf2", 999, 600_000),  # PBKDF2-HMAC-SHA256
    3200: ("bcrypt", 32, 1024),  # bcrypt cost 5 in the benchmark; websites typically use cost 10
}
BENCHMARK_COMMAND = ("foreach ($m in 0,1400,10900,3200) { .\\hashcat.exe -b -m $m | "
                     "Out-File -Append -Encoding utf8 benchmark.txt }") if sys.platform == "win32" else (
    "for m in 0 1400 10900 3200; do ./hashcat.bin -b -m $m; done >> benchmark.txt")
_UNITS = {"": 1.0, "k": 1e3, "M": 1e6, "G": 1e9, "T": 1e12, "P": 1e15}
_MODE_RE = re.compile(r"Hash-?mode:?\s*(\d+)", re.IGNORECASE)
_ITERATIONS_RE = re.compile(r"[\[(]Iterations:\s*(\d+)[\])]", re.IGNORECASE)
_SPEED_RE = re.compile(r"Speed\.#(\*|\d+)\.*:\s*([\d.]+)\s*([kMGTP]?)H/s")
_DEVICE_RE = re.compile(r"^\s*\*?\s*Device\s*#\d+:\s*(.+)$", re.MULTILINE)


@dataclass(frozen=True)
class BenchmarkResult:
    device: str  # e.g. "NVIDIA GeForce RTX 3080" ("" if not found)
    rates: dict  # scheme -> guesses/second at the settings this app estimates for
    measured: dict  # hashcat mode -> raw speed (H/s) as printed
    notes: tuple


def parse_hashcat_benchmark(text: str) -> BenchmarkResult:
    """Read the speeds out of `hashcat -b` output (hashcat 5.x-7.x text format)."""
    device = ""
    for match in _DEVICE_RE.finditer(text):
        name, _, rest = match.group(1).partition(",")
        if "skipped" not in rest.lower() and "skipped" not in name.lower():
            device = name.strip()
            break

    blocks: dict[int, dict] = {}
    current = None
    for line in text.splitlines():
        mode_match = _MODE_RE.search(line)
        if mode_match and "Speed." not in line:
            current = int(mode_match.group(1))
            iterations = _ITERATIONS_RE.search(line)
            blocks[current] = {"devices": {}, "total": None,
                               "iterations": int(iterations.group(1)) if iterations else None}
            continue
        speed = _SPEED_RE.search(line)
        if speed and current is not None:
            value = float(speed.group(2)) * _UNITS[speed.group(3)]
            if speed.group(1) == "*":
                blocks[current]["total"] = value
            else:
                blocks[current]["devices"][speed.group(1)] = value

    rates: dict[str, float] = {}
    measured: dict[int, float] = {}
    notes: list[str] = []
    for mode, block in blocks.items():
        speed = block["total"] if block["total"] is not None else sum(block["devices"].values())
        if mode not in HASHCAT_MODES or speed <= 0:
            continue
        scheme, default_iterations, target_iterations = HASHCAT_MODES[mode]
        iterations = block["iterations"] or default_iterations
        measured[mode] = speed
        # Speed x iterations is roughly constant, so rescale to the work factor we estimate for.
        rates[scheme] = speed * iterations / target_iterations
        if len(block["devices"]) > 1 and block["total"] is None:
            notes.append(f"Mode {mode}: added up {len(block['devices'])} devices.")
    missing = [s.label for s in SCHEMES if s.key not in rates and s.key != "argon2id"]
    if rates and missing:
        notes.append("Not in the benchmark, so estimated from your other speeds: " + ", ".join(missing) + ".")
    if rates:  # hashcat's benchmark doesn't cover this vault's Argon2id settings
        card = bandwidth_for_device(device)
        notes.append(f"Argon2id (this vault) is estimated from your card's memory bandwidth ({card[1]} GB/s)."
                     if card else "Argon2id (this vault) is estimated from your other speeds (card not recognised).")
    return BenchmarkResult(device, rates, measured, tuple(notes))


def make_custom_hardware(name: str, rates: dict, key: str | None = None, device: str = "") -> Hardware:
    clean = {s: float(r) for s, r in rates.items() if s in _SCHEMES and isinstance(r, (int, float)) and r > 0}
    if not clean:
        raise ValueError("No usable speeds")
    name = (name or "My PC").strip()[:60]
    measured = ", ".join(_SCHEMES[s].short for s in _SCHEMES if s in clean)
    card = bandwidth_for_device(device or name)
    return Hardware(key or f"custom:{name.lower()}", name, f"your benchmark ({measured})", clean, "custom",
                    source=device, bandwidth=card[1] * 1e9 if card else 0.0)


def set_custom_hardware(items: object) -> None:
    """Load the saved custom profiles (a list of {"name", "rates"} dicts); invalid ones are skipped."""
    _custom.clear()
    if not isinstance(items, list):
        return
    for item in items[:MAX_CUSTOM_HARDWARE]:
        if isinstance(item, dict) and isinstance(item.get("rates"), dict):
            try:
                hardware = make_custom_hardware(str(item.get("name", "")), item["rates"],
                                                device=str(item.get("device", "")))
            except (ValueError, TypeError):
                continue
            if all(h.key != hardware.key for h in all_hardware()):
                _custom.append(hardware)


def custom_hardware_config() -> list[dict]:
    return [{"name": h.label, "rates": dict(h.rates), "device": h.source} for h in _custom]


def add_custom_hardware(hardware: Hardware) -> None:
    _custom[:] = [h for h in _custom if h.key != hardware.key]
    _custom.append(hardware)
    del _custom[:-MAX_CUSTOM_HARDWARE]


def remove_custom_hardware(key: str) -> None:
    _custom[:] = [h for h in _custom if h.key != key]


def log10_seconds(bits: float, rate: float, average: bool = True) -> float:
    """log10 of the time to search 2**bits combinations at ``rate`` guesses/second.

    ``average`` = half the combinations (the expected time); otherwise all of them (worst case).
    """
    combinations = bits * _LOG2 - (_LOG2 if average and bits > 0 else 0.0)
    return combinations - math.log10(rate)


_SUPERSCRIPT = str.maketrans("0123456789-", "⁰¹²³⁴⁵⁶⁷⁸⁹⁻")


def scientific(log10_value: float, digits: int = 1) -> str:
    """10**log10_value written as e.g. '8.0 × 10⁴⁶'."""
    exponent = math.floor(log10_value)
    mantissa = 10 ** (log10_value - exponent)
    if round(mantissa, digits) >= 10:
        mantissa, exponent = mantissa / 10, exponent + 1
    return f"{mantissa:.{digits}f} × 10{str(exponent).translate(_SUPERSCRIPT)}"


def _two_sig(value: float) -> str:
    rounded = float(f"{value:.2g}")
    return f"{rounded:,.0f}" if rounded >= 10 else f"{rounded:g}"


def _plural(value: str, unit: str) -> str:
    return f"{value} {unit}" + ("" if value == "1" else "s")


def format_duration(log10_secs: float) -> str:
    """A readable duration from log10(seconds), e.g. '3.4 million years'."""
    if log10_secs < 0:
        return "less than a second"
    if log10_secs < 7.5:  # under ~1 year: exact units
        seconds = 10 ** log10_secs
        for limit, size, unit in ((60, 1, "second"), (3600, 60, "minute"), (86400, 3600, "hour"),
                                  (SECONDS_PER_YEAR, 86400, "day")):
            # Move up a unit when rounding would say e.g. "60 minutes" instead of "1 hour".
            if seconds < limit and float(_two_sig(seconds / size).replace(",", "")) < limit / size:
                return _plural(_two_sig(max(seconds / size, 1.0)), unit)
    log10_years = log10_secs - math.log10(SECONDS_PER_YEAR)
    if log10_years < 6:
        years = 10 ** log10_years
        return _plural(_two_sig(years), "year")
    for exponent, word in ((9, "million"), (12, "billion"), (15, "trillion")):
        if log10_years < exponent:
            return f"{_two_sig(10 ** (log10_years - (exponent - 3)))} {word} years"
    return f"{scientific(log10_years)} years"


def older_than_universe(log10_secs: float) -> bool:
    return log10_secs - math.log10(SECONDS_PER_YEAR) > math.log10(AGE_OF_UNIVERSE_YEARS)


@dataclass(frozen=True)
class Estimate:
    hardware: Hardware
    scheme: HashScheme
    rate: float
    average: str  # expected time (half the combinations)
    worst_case: str  # every combination
    smart_average: str  # dictionary/pattern-aware attacker, using effective entropy
    online_average: str
    log10_average: float
    log10_worst: float
    log10_smart: float
    log10_online: float


def estimate(charset_bits: float, effective_bits: float, hardware: str = DEFAULT_HARDWARE,
             scheme: str = DEFAULT_SCHEME) -> Estimate:
    rate = guesses_per_second(hardware, scheme)
    average = log10_seconds(charset_bits, rate)
    worst = log10_seconds(charset_bits, rate, average=False)
    smart = log10_seconds(effective_bits, rate)
    online = log10_seconds(min(charset_bits, effective_bits), ONLINE_GUESSES_PER_SECOND)
    return Estimate(
        hardware=get_hardware(hardware),
        scheme=_SCHEMES[scheme],
        rate=rate,
        average=format_duration(average),
        worst_case=format_duration(worst),
        smart_average=format_duration(smart),
        online_average=format_duration(online),
        log10_average=average,
        log10_worst=worst,
        log10_smart=smart,
        log10_online=online,
    )


# ============================================= this vault's own protection
#: Rows of the "if this were your vault's master password" estimate: this PC's processor (measured),
#: then graphics-card setups (estimated from memory bandwidth, like the Argon2id column).
VAULT_ROWS = (("pc", "This PC's processor, one guess at a time (measured)"),
              ("home", "Average home PC graphics card (RTX 4060), estimated"),
              ("rig", "Password-cracking rig (8 x RTX 5090), estimated"))
_vault_seconds_per_guess: float | None = None


def measure_vault_guess_seconds() -> float:
    """Time one Argon2id key derivation with this app's settings - the cost of every guess against a vault file.

    Uses a throwaway password and salt; measured once per run (about 0.15 s on a modern PC).
    """
    global _vault_seconds_per_guess
    if _vault_seconds_per_guess is None:
        import time

        from . import crypto

        kdf = crypto.new_kdf_params()
        start = time.perf_counter()
        key = crypto.derive_key("timing run - not a real password", kdf)
        elapsed = time.perf_counter() - start
        crypto.wipe(key)
        _vault_seconds_per_guess = max(elapsed, 1e-4)
    return _vault_seconds_per_guess


def vault_guess_seconds() -> float | None:
    """The measured time per vault guess, or None if it hasn't been measured yet."""
    return _vault_seconds_per_guess


def vault_estimate(charset_bits: float, effective_bits: float, seconds_per_guess: float) -> dict:
    """Average time to guess a *master password* against a stolen vault file.

    Keys: (row, "brute" | "smart") -> log10(seconds), for the rows in VAULT_ROWS.
    """
    speeds = {"pc": 1.0 / seconds_per_guess,
              "home": guesses_per_second("home", "argon2id"),
              "rig": guesses_per_second("rig", "argon2id")}
    out = {}
    for row, _label in VAULT_ROWS:
        out[(row, "brute")] = log10_seconds(charset_bits, speeds[row])
        out[(row, "smart")] = log10_seconds(effective_bits, speeds[row])
    return out


def format_rate(rate: float) -> str:
    """Guesses per second in words, e.g. '29.5 billion'."""
    for size, word in ((1e12, "trillion"), (1e9, "billion"), (1e6, "million"), (1e3, "thousand")):
        if rate >= size:
            return f"{rate / size:.3g} {word}"
    return f"{rate:.3g}"
