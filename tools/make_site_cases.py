"""Site-matching test cases for the Android app and the browser extension, made with the Windows code.

    python tools/make_site_cases.py

Writes android/app/src/test/resources/fixtures/site_cases.json: host -> registrable domain, as
pwvault/sitematch.py computes it. Android's PublicSuffixesTest and tools/check_extension_sites.js
must give the same answers.
"""

from __future__ import annotations

import json
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from pwvault import sitematch  # noqa: E402

OUT = ROOT / "android" / "app" / "src" / "test" / "resources" / "fixtures" / "site_cases.json"

HANDPICKED = [
    "alice.github.io", "www.alice.github.io", "github.io", "myapp.herokuapp.com", "x.y.azurewebsites.net",
    "login.mybank.co.il", "sklep.com.pl", "a.b.sklep.com.pl", "www.service.gov.au", "www.u-tokyo.ac.jp",
    "www.example.com", "example.com", "a.b.c.example.co.uk", "co.uk", "com", "www.ck", "a.b.ck",
    "x.city.kawasaki.jp", "city.kawasaki.jp", "WWW.Example.COM.", "localhost", "10.0.0.1", "192.168.1.10",
    "shop.xn--bcher-kva.de", "example.unknowntld", "a.example.unknowntld", "bucket.s3.amazonaws.com",
    "amazonaws.com", "www.amazonaws.com", "foo.blogspot.com", "blogspot.com", "accounts.google.com",
    "mail.google.co.uk", "sub.domain.example.com.au", "xn--80ak6aa92e.com", "a..b.com", "",
]

# International names as people type them. They must become the same ASCII as in browsers, so
# check_extension_sites.js checks these against Node's URL parser (the browsers' standard, UTS #46).
INTERNATIONAL = [
    "straße.de", "login.straße.de", "Straẞe.de", "ẞ.de", "faß.de", "ßß.de", "ß\u00ad.de",
    "münchen-straße.de", "Ａß.de", "①ß.de", "σοφος.gr", "σοφοΣ.gr", "ΣΟΦΟΣ.gr", "ΑΣ.gr",
    "σοφος.ελ", "ςςς.gr", "نامه\u200cای.ir", "क\u094d\u200dष.in", "ﬀ.com",
    "ｅｘａｍｐｌｅ.com", "é.fr", "e\u0301.fr", "😀.com", "😀ｅ.com", "x\u00adx.com", "İ.com",
    "Bücher.de", "ǅ.com", "☃.net", "example。com", "www．example｡co。uk", "a.b.c.éxample.co.uk",
]


def _unicode_rule(rule: str) -> str:
    return ".".join(label[4:].encode("ascii").decode("punycode") if label.startswith("xn--") else label
                    for label in rule.split("."))


def main() -> int:
    rules = [line.strip() for line in sitematch.SUFFIX_FILE.read_text(encoding="utf-8").splitlines()
             if line.strip() and not line.startswith("//")]
    rng = random.Random(20261211)
    hosts = list(HANDPICKED) + INTERNATIONAL
    # every international rule, written in its own script
    hosts += ["site." + _unicode_rule(rule.lstrip("!").replace("*", "wild")) for rule in rules if "xn--" in rule]
    for rule in rng.sample(rules, 400):
        base = rule.lstrip("!").replace("*", "wild")
        hosts += [base, f"site.{base}", f"www.site.{base}", f"a.b.site.{base}"]
    cases = {host: sitematch.base_domain(host) for host in hosts}
    OUT.write_text(json.dumps(cases, indent=1, ensure_ascii=False), encoding="utf-8")
    print(f"{len(cases)} cases -> {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
