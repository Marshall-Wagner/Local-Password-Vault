"""Which vault items belong to a web page (used by the browser extension's helper).

Same rule as the Android app's autofill and the extension itself: pages match on their registrable
domain from the Public Suffix List (publicsuffix.org), so an item saved for ``login.example.co.uk``
fills on ``www.example.co.uk`` - but never on ``example.co.uk.evil.net``, and an item for
``alice.github.io`` never fills on ``bob.github.io`` (shared hosting: each name is its own site).
"""

from __future__ import annotations

import encodings.idna
import functools
import re
import unicodedata
from pathlib import Path
from urllib.parse import urlsplit

from .models import Entry

SUFFIX_FILE = Path(__file__).with_name("public_suffixes.txt")
APP_SCHEME = "androidapp://"
_IPV4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")

# International names are written in ASCII the way browsers do it (UTS #46, non-transitional): the older
# IDNA2003 mapping, except that these four characters are kept, so "straße.de" is xn--strae-oqa.de
# (IDNA2003 would make it strasse.de, which no browser visits).
_KEPT = frozenset("\u00df\u03c2\u200c\u200d")  # sharp s, final sigma, zero-width non-joiner and joiner
_KEPT_SPLIT = re.compile("([\u00df\u03c2\u200c\u200d])")
_DOTS = re.compile("[\u3002\uff0e\uff61]")  # ideographic and full-width full stops separate labels too
_CAPITAL_SIGMA, _SIGMA = "\u03a3", "\u03c3"


def _lower(text: str) -> str:
    """Lower case without context rules: a capital sigma is always "σ" (browsers never make it "ς")."""
    return text.replace(_CAPITAL_SIGMA, _SIGMA).lower()


def hostname(url: str) -> str:
    """Host of a web address ("" for anything else); a bare "github.com" counts as a host too."""
    text = (url or "").strip().replace(_CAPITAL_SIGMA, _SIGMA)  # urlsplit lower-cases the host itself
    if not text:
        return ""
    try:
        if "://" in text:
            parts = urlsplit(text)
            return (parts.hostname or "").lower() if parts.scheme.lower() in ("http", "https") else ""
        if re.match(r"^[a-z][a-z0-9+.-]*:(?!\d)", text, re.IGNORECASE):
            return ""  # about:blank, mailto:..., javascript:... (but not "localhost:8080")
        return (urlsplit("https://" + text).hostname or "").lower()
    except ValueError:
        return ""


@functools.lru_cache(maxsize=1)
def _rules() -> tuple[frozenset[str], frozenset[str], frozenset[str]]:
    """(normal rules, wildcard parents "*.x" -> "x", exception rules "!x" -> "x")."""
    normal, wildcard, exception = set(), set(), set()
    for line in SUFFIX_FILE.read_text(encoding="utf-8").splitlines():
        rule = line.strip()
        if not rule or rule.startswith("//"):
            continue
        if rule.startswith("!"):
            exception.add(rule[1:])
        elif rule.startswith("*."):
            wildcard.add(rule[2:])
        else:
            normal.add(rule)
    return frozenset(normal), frozenset(wildcard), frozenset(exception)


def _map_part(part: str) -> str:
    """IDNA2003's mapping (nameprep) of a piece of a label; unchanged if IDNA2003 refuses it. Same as Android's
    IDN.toUnicode(IDN.toASCII(part)), length and "xn--" checks included."""
    if part.isascii() or part in _KEPT:
        return part
    try:
        mapped = encodings.idna.nameprep(part)
        if mapped:  # (a soft hyphen alone maps to nothing)
            encodings.idna.ToASCII(mapped)
        return mapped
    except UnicodeError:
        return part


def _ascii_label(label: str) -> str:
    """ASCII form of one lower-case label ("bücher" -> "xn--bcher-kva")."""
    if label.isascii():
        return label
    label = unicodedata.normalize("NFC", label)
    mapped = "".join(_map_part(part) for part in _KEPT_SPLIT.split(label))
    return mapped if mapped.isascii() else "xn--" + mapped.encode("punycode").decode("ascii")


def ascii_host(host: str) -> str:
    """A host name as browsers write it: lower case, international labels in punycode."""
    h = _DOTS.sub(".", _lower(host))
    return h if h.isascii() else ".".join(_ascii_label(label) for label in h.split("."))


def public_suffix(host: str) -> str:
    """The public suffix of an ASCII host name: "co.uk" for "www.example.co.uk"."""
    normal, wildcard, exception = _rules()
    labels = host.split(".")
    for i in range(len(labels)):
        candidate = ".".join(labels[i:])
        if candidate in exception:
            return ".".join(labels[i + 1:])
        if candidate in normal or (i + 1 < len(labels) and ".".join(labels[i + 1:]) in wildcard):
            return candidate
    return labels[-1]  # the default rule: any top-level domain


def base_domain(host: str) -> str:
    """The registrable domain ("site") of a host; IP addresses, single names and public suffixes themselves
    stand for just that exact host."""
    h = _DOTS.sub(".", _lower((host or "").strip())).rstrip(".")
    if not h or ":" in h or h.startswith("[") or _IPV4.match(h) or "." not in h:
        return h
    h = ascii_host(h)
    if "" in h.split("."):
        return h  # "a..b" isn't a real host name
    suffix = public_suffix(h)
    if suffix == h:
        return h
    return ".".join(h.split(".")[-(suffix.count(".") + 2):])


def site_of(url: str) -> str:
    """'https://login.github.com/session' -> 'github.com'."""
    return base_domain(hostname(url))


def entry_matches(entry: Entry, url: str) -> bool:
    want = site_of(url)
    return bool(want) and any(site_of(u) == want for u in entry.urls)


def matching_entries(entries: list[Entry], url: str) -> list[Entry]:
    found = [e for e in entries if (e.password or e.login_name or e.totp) and entry_matches(e, url)]
    return sorted(found, key=lambda e: e.title.lower())
