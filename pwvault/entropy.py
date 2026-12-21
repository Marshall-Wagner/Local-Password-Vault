"""Password entropy and strength analysis.

Two figures are computed for every password:

* **Charset (naive) entropy** = ``length x log2(pool)`` where *pool* is the
  size of the character classes used (a-z 26, A-Z 26, 0-9 10, symbols 33,
  other Unicode ~100). This is the textbook number. It assumes every
  character was picked at random, so it is an *upper bound*.

* **Effective entropy** is a pattern-aware estimate. The password is split
  into the cheapest combination of guessable pieces: common passwords,
  dictionary words (including capitalisation, leetspeak and reversed
  spellings), your own username/site name, alphabetical or numeric sequences,
  keyboard walks, repeats and years. Whatever is left over is costed as
  random characters. Ratings use this figure, so ``P@ssw0rd2024!`` is
  (correctly) rated weak even though its charset entropy looks high.

Ratings (effective bits): < 28 Very Weak, < 36 Weak, < 60 Fair, < 80 Strong,
otherwise Very Strong.
"""

from __future__ import annotations

import math
import re
import string
from collections import Counter
from dataclasses import dataclass
from functools import lru_cache
from typing import Iterable, Sequence
from urllib.parse import urlparse

from .wordlists import MAX_WORD_LENGTH, N_COMMON_PASSWORDS, RANKED_WORDS

RATINGS = ("Very Weak", "Weak", "Fair", "Strong", "Very Strong")
THRESHOLDS = (28.0, 36.0, 60.0, 80.0)  # boundaries between the ratings above

CLASS_POOLS = {"lowercase": 26, "uppercase": 26, "digits": 10, "symbols": 33, "unicode": 100}

OFFLINE_GUESSES_PER_SECOND = 1e10  # fast-hash cracking rig (offline attack)
ONLINE_GUESSES_PER_SECOND = 10.0  # unthrottled login form (online attack)

MIN_WORD_LENGTH = 3
MAX_PATTERN_SCAN = 128  # characters beyond this are costed as random
TOKEN_BITS = 1.0  # extra cost per pattern piece (which pattern / where it is)

_LEET_TABLES = (
    str.maketrans({"@": "a", "4": "a", "8": "b", "(": "c", "{": "c", "3": "e", "6": "g", "9": "g",
                   "1": "i", "!": "i", "|": "i", "0": "o", "$": "s", "5": "s", "7": "t", "+": "t"}),
    str.maketrans({"@": "a", "4": "a", "3": "e", "1": "l", "|": "l", "!": "l", "0": "o", "$": "s",
                   "5": "s", "7": "t"}),
)

_KEY_ROWS = ("`1234567890-=", "qwertyuiop[]\\", "asdfghjkl;'", "zxcvbnm,./")
_KEY_ROWS_SHIFTED = ("~!@#$%^&*()_+", "QWERTYUIOP{}|", 'ASDFGHJKL:"', "ZXCVBNM<>?")
_KEY_POSITIONS: dict[str, tuple[int, int, bool]] = {}
for _row, (_plain, _shifted) in enumerate(zip(_KEY_ROWS, _KEY_ROWS_SHIFTED)):
    for _col, (_a, _b) in enumerate(zip(_plain, _shifted)):
        _KEY_POSITIONS[_a] = (_row, _col, False)
        _KEY_POSITIONS[_b] = (_row, _col, True)
_KEYBOARD_KEYS = 47

_GREEDY_REPEAT = re.compile(r"(.+)\1+", re.S)
_LAZY_REPEAT = re.compile(r"(.+?)\1+", re.S)
_YEAR = re.compile(r"(?:19|20)\d\d")

_STOPWORDS = {"www", "com", "net", "org", "http", "https", "the", "and", "app", "login",
              "account", "mail", "web", "site"}


# --------------------------------------------------------------------------- data
@dataclass(frozen=True)
class PatternMatch:
    start: int
    end: int
    kind: str  # common password | dictionary word | personal info | sequence | keyboard | repeat | year
    token: str
    bits: float
    detail: str = ""

    def describe(self) -> str:
        token = self.token if len(self.token) <= 24 else self.token[:21] + "..."
        label = {
            "common password": "Common password",
            "dictionary word": "Dictionary word",
            "personal info": "Contains the site name or username",
            "sequence": "Sequence",
            "keyboard": "Keyboard pattern",
            "repeat": "Repetition",
            "year": "Year",
        }.get(self.kind, self.kind)
        extra = f" ({self.detail})" if self.detail else ""
        return f'{label}: "{token}"{extra}'


@dataclass(frozen=True)
class StrengthReport:
    length: int
    char_classes: tuple[str, ...]
    pool_size: int
    naive_bits: float
    effective_bits: float
    score: int  # 0..4
    rating: str
    crack_time_offline: str
    crack_time_online: str
    patterns: tuple[PatternMatch, ...]
    warnings: tuple[str, ...]
    suggestions: tuple[str, ...]

    @property
    def is_weak(self) -> bool:
        return self.score <= 1

    def summary(self) -> str:
        return f"{self.rating} - {self.effective_bits:.0f} bits"


# ------------------------------------------------------------------ basic metrics
def character_classes(password: str) -> tuple[str, ...]:
    classes = []
    if any(c in string.ascii_lowercase for c in password):
        classes.append("lowercase")
    if any(c in string.ascii_uppercase for c in password):
        classes.append("uppercase")
    if any(c in string.digits for c in password):
        classes.append("digits")
    if any(c.isascii() and not c.isalnum() for c in password):
        classes.append("symbols")
    if any(not c.isascii() for c in password):
        classes.append("unicode")
    return tuple(classes)


def pool_size(password: str) -> int:
    return sum(CLASS_POOLS[c] for c in character_classes(password))


def naive_entropy(password: str) -> float:
    """Charset entropy: length x log2(pool size)."""
    pool = pool_size(password)
    return len(password) * math.log2(pool) if password and pool > 1 else 0.0


def rating_for_bits(bits: float) -> tuple[int, str]:
    score = sum(1 for t in THRESHOLDS if bits >= t)
    return score, RATINGS[score]


def human_duration(seconds: float) -> str:
    if seconds < 1:
        return "less than a second"
    minute, hour, day = 60, 3600, 86400
    month, year = 2_629_746, 31_556_952
    if seconds < minute:
        value, unit = seconds, "second"
    elif seconds < hour:
        value, unit = seconds / minute, "minute"
    elif seconds < day:
        value, unit = seconds / hour, "hour"
    elif seconds < month:
        value, unit = seconds / day, "day"
    elif seconds < year:
        value, unit = seconds / month, "month"
    else:
        years = seconds / year
        if years < 100:
            value, unit = years, "year"
        elif years < 1e3:
            return "centuries"
        elif years < 1e6:
            return "thousands of years"
        elif years < 1e9:
            return "millions of years"
        elif years < 1e12:
            return "billions of years"
        else:
            return "longer than the age of the universe"
    value = round(value)
    return f"{value} {unit}{'' if value == 1 else 's'}"


def crack_time(bits: float, guesses_per_second: float) -> str:
    """Average time to guess (half the search space) at the given rate."""
    guesses = 2.0 ** (min(bits, 1000.0) - 1) if bits > 1 else 1.0
    return human_duration(guesses / guesses_per_second)


# ----------------------------------------------------------------- pattern finders
def _uppercase_bits(token: str) -> float:
    letters = [c for c in token if c.isalpha()]
    upper = sum(1 for c in letters if c.isupper())
    if upper == 0:
        return 0.0
    lower = len(letters) - upper
    if lower == 0 or (upper == 1 and (letters[0].isupper() or letters[-1].isupper())):
        return 1.0
    variations = sum(math.comb(len(letters), k) for k in range(1, min(upper, lower) + 1))
    return math.log2(variations)


def _dictionary_matches(password: str, personal: dict[str, int]) -> list[PatternMatch]:
    lower = password.lower()
    if len(lower) != len(password):  # rare Unicode case-mapping that changes length
        lower = password
    variants = [lower]
    for table in _LEET_TABLES:
        translated = lower.translate(table)
        if translated != lower and translated not in variants:
            variants.append(translated)

    max_len = max(MAX_WORD_LENGTH, max((len(w) for w in personal), default=0))
    best: dict[tuple[int, int], PatternMatch] = {}
    n = len(password)
    for is_leet, variant in enumerate(variants):
        for i in range(n):
            for j in range(i + MIN_WORD_LENGTH, min(n, i + max_len) + 1):
                word = variant[i:j]
                hit = _lookup(word, personal)
                reversed_ = False
                if hit is None and j - i >= 4:
                    hit = _lookup(word[::-1], personal)
                    reversed_ = hit is not None
                if hit is None:
                    continue
                subs = sum(1 for a, b in zip(lower[i:j], word) if a != b) if is_leet else 0
                if is_leet and subs == 0:
                    continue  # already found in the plain variant
                rank, kind = hit
                token = password[i:j]
                bits = math.log2(rank + 1) + _uppercase_bits(token) + subs + (1.0 if reversed_ else 0.0)
                details = []
                if subs:
                    details.append("leetspeak")
                if reversed_:
                    details.append("reversed")
                match = PatternMatch(i, j, kind, token, bits, ", ".join(details))
                if (i, j) not in best or bits < best[(i, j)].bits:
                    best[(i, j)] = match
    return list(best.values())


def _lookup(word: str, personal: dict[str, int]) -> tuple[int, str] | None:
    if word in personal:
        return personal[word], "personal info"
    rank = RANKED_WORDS.get(word)
    if rank is None:
        return None
    return rank, "common password" if rank <= N_COMMON_PASSWORDS else "dictionary word"


def _char_kind(c: str) -> str:
    if c in string.ascii_lowercase:
        return "l"
    if c in string.ascii_uppercase:
        return "u"
    if c in string.digits:
        return "d"
    return ""


def _sequence_matches(password: str) -> list[PatternMatch]:
    """abc, 1234, zyx, 2468, ACEG ..."""
    out = []
    n, i = len(password), 0
    while i < n - 1:
        kind = _char_kind(password[i])
        delta = ord(password[i + 1]) - ord(password[i])
        if kind and _char_kind(password[i + 1]) == kind and 1 <= abs(delta) <= 2:
            j = i + 1
            while (j + 1 < n and _char_kind(password[j + 1]) == kind
                   and ord(password[j + 1]) - ord(password[j]) == delta):
                j += 1
            length = j - i + 1
            if length >= 3:
                token = password[i:j + 1]
                if token[0] in "aAzZ019":
                    base = 2.0  # obvious starting point
                else:
                    base = math.log2(10 if kind == "d" else 26)
                bits = base + math.log2(length) + (1.0 if delta < 0 else 0.0) + (1.0 if abs(delta) == 2 else 0.0)
                out.append(PatternMatch(i, j + 1, "sequence", token, bits))
            i = j
        else:
            i += 1
    return out


def _keyboard_matches(password: str) -> list[PatternMatch]:
    """Runs along a QWERTY row: qwerty, asdf, zxcvb, 7890, !@#$ ..."""
    out = []
    n, i = len(password), 0
    while i < n - 1:
        a, b = _KEY_POSITIONS.get(password[i]), _KEY_POSITIONS.get(password[i + 1])
        if a and b and a[0] == b[0] and abs(b[1] - a[1]) == 1:
            direction = b[1] - a[1]
            j = i + 1
            while j + 1 < n:
                p, q = _KEY_POSITIONS.get(password[j]), _KEY_POSITIONS.get(password[j + 1])
                if p and q and p[0] == q[0] and q[1] - p[1] == direction:
                    j += 1
                else:
                    break
            length = j - i + 1
            if length >= 4:
                token = password[i:j + 1]
                shifted = sum(1 for c in token if _KEY_POSITIONS[c][2])
                shift_bits = 0.0 if shifted == 0 else 1.0 if shifted == length else 1.0 + min(shifted, length - shifted)
                bits = math.log2(_KEYBOARD_KEYS) + math.log2(length) + (1.0 if direction < 0 else 0.0) + shift_bits
                out.append(PatternMatch(i, j + 1, "keyboard", token, bits))
            i = j
        else:
            i += 1
    return out


def _year_matches(password: str) -> list[PatternMatch]:
    out = []
    for i in range(len(password) - 3):
        token = password[i:i + 4]
        if _YEAR.fullmatch(token):
            out.append(PatternMatch(i, i + 4, "year", token, math.log2(120)))
    return out


def _repeat_matches(password: str, personal: dict[str, int], depth: int) -> list[PatternMatch]:
    """aaaa, abcabc, 123123 ... (cost = cost of the repeated unit + log2(count))."""
    out = []
    seen: set[tuple[int, int, str]] = set()
    for i in range(len(password)):
        for regex in (_GREEDY_REPEAT, _LAZY_REPEAT):
            m = regex.match(password, i)
            if not m:
                continue
            whole, unit = m.group(0), m.group(1)
            key = (i, len(whole), unit)
            if len(whole) < 3 or key in seen:  # "xx" in a random password is coincidence
                continue
            seen.add(key)
            count = len(whole) // len(unit)
            unit_bits, _ = _estimate(unit, personal, depth + 1)
            bits = unit_bits + math.log2(count)
            out.append(PatternMatch(i, i + len(whole), "repeat", whole, bits, f'"{unit}" x{count}'))
    return out


# ---------------------------------------------------------------------- estimator
def _estimate(password: str, personal: dict[str, int], depth: int = 0) -> tuple[float, tuple[PatternMatch, ...]]:
    """Cheapest decomposition of ``password`` into patterns + random characters (in bits)."""
    n = len(password)
    if n == 0:
        return 0.0, ()
    per_char = math.log2(max(pool_size(password), 2))
    scan = password[:MAX_PATTERN_SCAN]
    matches = (_dictionary_matches(scan, personal) + _sequence_matches(scan)
               + _keyboard_matches(scan) + _year_matches(scan))
    if depth < 1:
        matches += _repeat_matches(scan, personal, depth)

    by_end: dict[int, list[PatternMatch]] = {}
    for m in matches:
        by_end.setdefault(m.end, []).append(m)

    # Dynamic programming: best[k] = cheapest cost of password[:k].
    best = [0.0] + [math.inf] * n
    back: list[PatternMatch | None] = [None] * (n + 1)
    for k in range(1, n + 1):
        best[k] = best[k - 1] + per_char  # treat char k-1 as random
        for m in by_end.get(k, ()):
            cost = best[m.start] + m.bits + TOKEN_BITS
            if cost < best[k]:
                best[k], back[k] = cost, m

    used: list[PatternMatch] = []
    k = n
    while k > 0:
        m = back[k]
        if m is None:
            k -= 1
        else:
            used.append(m)
            k = m.start
    used.reverse()
    return min(best[n], naive_entropy(password)), tuple(used)


# ------------------------------------------------------------------------- public
def user_inputs_for(title: str = "", username: str = "", email: str = "",
                    urls: Sequence[str] = ()) -> tuple[str, ...]:
    """Words an attacker targeting *this* account would try (site name, username...)."""
    words: set[str] = set()
    local_part = email.split("@", 1)[0] if email else ""
    for text in (title, username, local_part):
        if not text:
            continue
        if len(text) >= MIN_WORD_LENGTH:
            words.add(text.lower())
        for part in re.split(r"[^0-9A-Za-z]+", text):
            # "smith88" is checked as "smith88" and as "smith", so "Smith1988!" is caught too.
            for piece in (part, *re.findall(r"[A-Za-z]+|[0-9]+", part)):
                if len(piece) >= MIN_WORD_LENGTH:
                    words.add(piece.lower())
    for url in urls:
        try:
            host = urlparse(url if "://" in url else f"https://{url}").hostname or ""
        except ValueError:
            continue
        for label in host.split("."):
            if len(label) >= MIN_WORD_LENGTH:
                words.add(label.lower())
    return tuple(sorted(w for w in words if w not in _STOPWORDS))


def personal_words_in(password: str, user_inputs: Iterable[str]) -> list[str]:
    """Which of ``user_inputs`` appear in the password (ignoring case, leetspeak and reversal)."""
    lower = password.lower()
    variants = {lower, *(lower.translate(table) for table in _LEET_TABLES)}
    variants |= {v[::-1] for v in variants}
    found = [w for w in user_inputs if len(w) >= MIN_WORD_LENGTH and any(w.lower() in v for v in variants)]
    # Report "github" rather than also "github.com"/"www.github.com" containing it, longest first.
    return sorted({w.lower() for w in found}, key=len, reverse=True)


def entry_user_inputs(entry) -> tuple[str, ...]:
    return user_inputs_for(entry.title, entry.username, entry.email, entry.urls)


def analyze_password(password: str, user_inputs: Iterable[str] = ()) -> StrengthReport:
    """Full strength report for one password. Results are cached."""
    inputs = tuple(sorted({w.lower() for w in user_inputs if w and len(w) >= MIN_WORD_LENGTH}))
    return _analyze(password, inputs)


def analyze_password_uncached(password: str, user_inputs: Iterable[str] = ()) -> StrengthReport:
    """Same as analyze_password, but the result isn't kept in the cache.

    Used by the password checker, so passwords typed there don't linger in memory.
    """
    inputs = tuple(sorted({w.lower() for w in user_inputs if w and len(w) >= MIN_WORD_LENGTH}))
    return _analyze.__wrapped__(password, inputs)


def clear_cache() -> None:
    """Drop cached results (they contain passwords) - called when the vault locks."""
    _analyze.cache_clear()


@lru_cache(maxsize=4096)
def _analyze(password: str, inputs: tuple[str, ...]) -> StrengthReport:
    personal = {word: rank for rank, word in enumerate(inputs, start=1)}
    classes = character_classes(password)
    naive = naive_entropy(password)
    effective, patterns = _estimate(password, personal)
    score, rating = rating_for_bits(effective)

    warnings: list[str] = []
    suggestions: list[str] = []
    kinds = {p.kind for p in patterns}
    if not password:
        warnings.append("No password set.")
    else:
        if len(password) < 12:
            warnings.append(f"Short: only {len(password)} characters.")
        if len(classes) == 1:
            warnings.append(f"Uses only {classes[0]}.")
        if "common password" in kinds:
            warnings.append("Contains a commonly used password.")
        if "personal info" in kinds:
            warnings.append("Contains the site name, title or username.")
        if "dictionary word" in kinds:
            warnings.append("Built from common words.")
        if kinds & {"sequence", "keyboard"}:
            warnings.append("Contains a predictable sequence or keyboard pattern.")
        if "repeat" in kinds:
            warnings.append("Contains repeated characters or patterns.")
        if "year" in kinds:
            warnings.append("Contains a year, which is easy to guess.")
        if any(p.detail and "leetspeak" in p.detail for p in patterns):
            suggestions.append("Swapping letters for look-alike symbols (@ for a, 0 for o) adds very little strength.")
    if score < 3:
        if len(password) < 15:
            suggestions.append("Use at least 15 characters.")
        if len(classes) < 3:
            suggestions.append("Mix upper- and lowercase letters, digits and symbols.")
        suggestions.append("Replace it with a random 15-64 character password from the generator.")

    return StrengthReport(
        length=len(password),
        char_classes=classes,
        pool_size=pool_size(password),
        naive_bits=naive,
        effective_bits=effective,
        score=score,
        rating=rating,
        crack_time_offline=crack_time(effective, OFFLINE_GUESSES_PER_SECOND),
        crack_time_online=crack_time(effective, ONLINE_GUESSES_PER_SECOND),
        patterns=patterns,
        warnings=tuple(warnings),
        suggestions=tuple(suggestions),
    )


# ------------------------------------------------------------------ vault audit
@dataclass(frozen=True)
class EntryAudit:
    entry_id: str
    title: str
    username: str
    report: StrengthReport
    reused_with: int  # how many *other* items share this password
    issues: tuple[str, ...]

    @property
    def needs_attention(self) -> bool:
        return self.report.score <= 2 or self.reused_with > 0


@dataclass(frozen=True)
class VaultAudit:
    items: tuple[EntryAudit, ...]
    total_entries: int
    without_password: int
    rating_counts: dict
    reused_passwords: int  # distinct passwords used by more than one item
    reused_entries: int  # items whose password is shared with another item
    average_bits: float
    health_score: int  # 0-100: share of passwords that are strong AND unique


def audit_entries(entries: Sequence) -> VaultAudit:
    """Analyse every stored password: strength, reuse and specific problems."""
    with_pw = [e for e in entries if e.password]
    counts = Counter(e.password for e in with_pw)
    items = []
    for e in with_pw:
        report = analyze_password(e.password, entry_user_inputs(e))
        reused = counts[e.password] - 1
        kinds = {p.kind for p in report.patterns}
        issues = []
        if reused:
            issues.append(f"Reused in {reused} other item{'s' if reused > 1 else ''}")
        if "common password" in kinds:
            issues.append("Common password")
        if "personal info" in kinds:
            issues.append("Contains site/username")
        if report.length < 12:
            issues.append(f"Short ({report.length} chars)")
        if len(report.char_classes) == 1:
            issues.append("One character type")
        if kinds & {"sequence", "keyboard", "repeat"}:
            issues.append("Predictable pattern")
        if "dictionary word" in kinds and "common password" not in kinds:
            issues.append("Dictionary words")
        items.append(EntryAudit(e.id, e.title, e.login_name, report, reused, tuple(issues)))

    rating_counts = {r: 0 for r in RATINGS}
    for item in items:
        rating_counts[item.report.rating] += 1
    good = sum(1 for item in items if item.report.score >= 3 and item.reused_with == 0)
    return VaultAudit(
        items=tuple(items),
        total_entries=len(entries),
        without_password=len(entries) - len(with_pw),
        rating_counts=rating_counts,
        reused_passwords=sum(1 for c in counts.values() if c > 1),
        reused_entries=sum(1 for item in items if item.reused_with),
        average_bits=(sum(i.report.effective_bits for i in items) / len(items)) if items else 0.0,
        health_score=round(100 * good / len(items)) if items else 100,
    )
