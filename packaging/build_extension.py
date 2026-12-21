"""Package the browser extension.

* Firefox: browser-extension/local-password-vault-firefox.zip - upload it at addons.mozilla.org (Submit a New
  Add-on > On your own) to get a signed .xpi you can install permanently.
* Chrome / Edge: completes the browser-extension/chrome folder (its manifest, service worker and PNG icons
  plus the shared code from the firefox folder), ready for "Load unpacked" on chrome://extensions or
  edge://extensions.

The code is written once, in browser-extension/firefox; only the manifests differ. Run directly or via
packaging/build.py.
"""

from __future__ import annotations

import json
import shutil
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "browser-extension" / "firefox"
CHROME = ROOT / "browser-extension" / "chrome"
OUTPUT = ROOT / "browser-extension" / "local-password-vault-firefox.zip"
SHARED = ("psl.js", "common.js", "background.js", "content.js", "popup", "icons/icon.svg")


def build_chrome() -> int:
    """Copy the shared code next to the Chrome manifest. Returns the number of files copied."""
    copied = 0
    for name in SHARED:
        source, target = SOURCE / name, CHROME / name
        if source.is_dir():
            shutil.rmtree(target, ignore_errors=True)
            shutil.copytree(source, target)
            copied += sum(1 for p in target.rglob("*") if p.is_file())
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, target)
            copied += 1
    firefox = json.loads((SOURCE / "manifest.json").read_text(encoding="utf-8"))
    chrome = json.loads((CHROME / "manifest.json").read_text(encoding="utf-8"))
    if firefox["version"] != chrome["version"]:
        raise SystemExit(f"The Firefox ({firefox['version']}) and Chrome ({chrome['version']}) manifests must have "
                         "the same version.")
    return copied


def main() -> int:
    manifest = json.loads((SOURCE / "manifest.json").read_text(encoding="utf-8"))
    files = sorted(p for p in SOURCE.rglob("*") if p.is_file())
    with zipfile.ZipFile(OUTPUT, "w", zipfile.ZIP_DEFLATED) as zf:
        for path in files:
            zf.write(path, path.relative_to(SOURCE).as_posix())  # manifest.json must be at the top level
    print(f"Firefox extension {manifest['version']}: {OUTPUT} ({len(files)} files)")
    copied = build_chrome()
    print(f"Chrome / Edge / Opera extension {manifest['version']}: {CHROME} (shared code copied: {copied} files)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
