"""Cryptographically secure random password generator (15-64 characters)."""

from __future__ import annotations

import math
import secrets
import string
from dataclasses import asdict, dataclass, replace

MIN_LENGTH = 15
MAX_LENGTH = 64
DEFAULT_LENGTH = 24

LOWERCASE = string.ascii_lowercase
UPPERCASE = string.ascii_uppercase
DIGITS = string.digits
# Quotes, backslash and backtick are left out by default because many sites
# and tools mishandle them; the set is editable in the generator window.
DEFAULT_SYMBOLS = "!#$%&()*+,-./:;<=>?@[]^_{|}~"
AMBIGUOUS = set("Il1|O0o")

_rng = secrets.SystemRandom()


@dataclass
class GeneratorOptions:
    length: int = DEFAULT_LENGTH
    lowercase: bool = True
    uppercase: bool = True
    digits: bool = True
    symbols: bool = True
    symbol_set: str = DEFAULT_SYMBOLS
    exclude_ambiguous: bool = False

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict | None) -> "GeneratorOptions":
        opts = cls()
        for key, value in (data or {}).items():
            if hasattr(opts, key) and isinstance(value, type(getattr(opts, key))):
                setattr(opts, key, value)
        opts.length = min(max(opts.length, MIN_LENGTH), MAX_LENGTH)
        return opts


def character_pools(opts: GeneratorOptions) -> list[str]:
    """The character classes selected in ``opts`` (each de-duplicated)."""
    pools = []
    if opts.lowercase:
        pools.append(LOWERCASE)
    if opts.uppercase:
        pools.append(UPPERCASE)
    if opts.digits:
        pools.append(DIGITS)
    if opts.symbols:
        symbols = "".join(dict.fromkeys(c for c in opts.symbol_set if c.isprintable() and not c.isspace()))
        if symbols:
            pools.append(symbols)
    if opts.exclude_ambiguous:
        pools = ["".join(c for c in pool if c not in AMBIGUOUS) for pool in pools]
    return [pool for pool in pools if pool]


def alphabet(opts: GeneratorOptions) -> str:
    return "".join(dict.fromkeys("".join(character_pools(opts))))


def generate_password(opts: GeneratorOptions | None = None, **overrides) -> str:
    """Generate a random password using the OS CSPRNG.

    At least one character from every selected class is included, then the
    result is shuffled so their positions are random too.
    """
    opts = replace(opts or GeneratorOptions(), **overrides)
    if not MIN_LENGTH <= opts.length <= MAX_LENGTH:
        raise ValueError(f"Length must be between {MIN_LENGTH} and {MAX_LENGTH} characters")
    pools = character_pools(opts)
    if not pools:
        raise ValueError("Select at least one character type")
    chars = alphabet(opts)
    password = [secrets.choice(pool) for pool in pools]
    password += [secrets.choice(chars) for _ in range(opts.length - len(password))]
    _rng.shuffle(password)
    return "".join(password)


def generator_entropy_bits(opts: GeneratorOptions) -> float:
    """Entropy of a password produced with ``opts``: length x log2(alphabet size)."""
    size = len(alphabet(opts))
    return opts.length * math.log2(size) if size > 1 else 0.0
