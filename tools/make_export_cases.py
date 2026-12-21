"""Export test cases for the Android app, made with the Windows code.

    python tools/make_export_cases.py

Writes to android/app/src/test/resources/fixtures/:
* export_cases.json - sample items, the exact CSV the Windows app exports for them, and the Bitwarden and
  Proton Pass documents it makes. Android's ExportParityTest must produce the same.
* export_bitwarden.json / export_proton.zip - the Windows app's encrypted exports of the same items
  (passphrase in export_cases.json), and what the Windows app imports from them. Android must read them alike.
Re-running changes the random parts (salts, ids), so only re-run it when the formats change.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from pwvault import exporters, importers  # noqa: E402
from test_exporters import PASSPHRASE, rich_entries, sample_entries  # noqa: E402

FIXTURES = ROOT / "android" / "app" / "src" / "test" / "resources" / "fixtures"
OUT = FIXTURES / "export_cases.json"


def imported(name: str, data: bytes | str) -> list[dict]:
    path = FIXTURES / name
    exporters.write_file(path, data)
    result = importers.import_file(path, lambda kind, _name: PASSPHRASE)
    return [{k: v for k, v in e.to_dict().items() if k != "id"} for e in result.entries]


def main() -> int:
    entries, rich = sample_entries(), rich_entries()
    cases = {
        "entries": [e.to_dict() for e in entries],
        "csv": exporters.to_csv(entries),
        "rich_entries": [e.to_dict() for e in rich],
        "bitwarden": exporters.to_bitwarden(rich),
        "proton": exporters.to_proton(rich),
        "passphrase": PASSPHRASE,
        "imported": {
            "export_bitwarden.json": imported("export_bitwarden.json", exporters.to_bitwarden_encrypted(rich, PASSPHRASE)),
            "export_proton.zip": imported("export_proton.zip", exporters.to_proton_pgp_zip(rich, PASSPHRASE)),
        },
    }
    OUT.write_text(json.dumps(cases, indent=1, ensure_ascii=False), encoding="utf-8")
    print(f"{len(entries)} + {len(rich)} items -> {OUT.relative_to(ROOT)}, export_bitwarden.json, export_proton.zip")
    return 0


if __name__ == "__main__":
    sys.exit(main())
