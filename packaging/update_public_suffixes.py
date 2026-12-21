"""Refresh the Public Suffix List copies used for matching logins to websites.

The list (https://publicsuffix.org/list/) says where a "site" ends: login.example.co.uk and
www.example.co.uk are one site (example.co.uk), but alice.github.io and bob.github.io are two. The
Windows app, the browser extension and the Android app all read the same rules, written here as ASCII
(internationalised labels in punycode), one rule per line:

    python packaging/update_public_suffixes.py [path/to/public_suffix_list.dat]

Without a path it downloads the current list from publicsuffix.org.
"""

from __future__ import annotations

import json
import re
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
URL = "https://publicsuffix.org/list/public_suffix_list.dat"
TEXT_COPIES = (ROOT / "pwvault" / "public_suffixes.txt",
               ROOT / "android" / "app" / "src" / "main" / "resources" / "public_suffixes.txt")
JS_COPY = ROOT / "browser-extension" / "firefox" / "psl.js"

from pwvault.sitematch import ascii_host  # noqa: E402 - the apps' own conversion, the way browsers do it


def ascii_rule(rule: str) -> str:
    prefix = "!" if rule.startswith("!") else ""
    return prefix + ascii_host(rule.lstrip("!"))


def convert(source: str) -> tuple[list[str], str]:
    rules: list[str] = []
    for line in source.splitlines():
        line = line.strip()
        if not line or line.startswith("//"):
            continue
        rule = line.split()[0]
        converted = ascii_rule(rule)
        if converted not in rules:
            rules.append(converted)
    version = re.search(r"//\s*VERSION:\s*(\S+)", source)
    return rules, version.group(1) if version else "unknown"


def header(version: str, comment: str) -> str:
    lines = [
        f"Public Suffix List (https://publicsuffix.org/list/), version {version}.",
        "Converted to ASCII rules (punycode), one per line, by packaging/update_public_suffixes.py.",
        "This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0. If a copy",
        "of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.",
    ]
    return "".join(f"{comment} {line}\n" for line in lines)


def main(argv: list[str]) -> int:
    if len(argv) > 1:
        source = Path(argv[1]).read_text(encoding="utf-8")
    else:
        request = urllib.request.Request(URL, headers={"User-Agent": "public-suffix-update"})
        with urllib.request.urlopen(request, timeout=60) as response:  # noqa: S310 - fixed https URL
            source = response.read().decode("utf-8")
    rules, version = convert(source)
    if len(rules) < 5000 or "com" not in rules:
        print("That doesn't look like the Public Suffix List - nothing written.")
        return 1
    text = header(version, "//") + "\n".join(rules) + "\n"
    for path in TEXT_COPIES:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    JS_COPY.write_text(header(version, "//") + "/* exported LPV_PUBLIC_SUFFIXES */\n"
                       f"var LPV_PUBLIC_SUFFIXES = {json.dumps(chr(10).join(rules))};\n",
                       encoding="utf-8", newline="\n")
    print(f"{len(rules)} rules (version {version}) written to:")
    for path in (*TEXT_COPIES, JS_COPY):
        print(f"  {path.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
