"""After a failed GitHub build: show what failed as annotations on the run.

Annotations appear on the run's page and can be read through GitHub's API without signing in (the full log
can't), so a failure can be looked into from anywhere. Each failing test becomes one annotation with its
traceback; if no test failed (the build itself did), the end of the log is shown instead.

Usage (in .github/workflows/linux-build.yml):  python3 tools/report_failures.py build.log
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

MAX_ANNOTATIONS = 10  # GitHub shows at most 10 errors per step
MAX_CHARS = 6000
SEPARATOR = re.compile(r"^(={20,}|-{20,})$")  # unittest's lines around each failure


def _escape(text: str, is_property: bool = False) -> str:
    text = text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    return text.replace(":", "%3A").replace(",", "%2C") if is_property else text


def failures(log: str) -> list[tuple[str, str]]:
    """(title, traceback) for each "FAIL:" / "ERROR:" block in unittest's output."""
    lines = log.splitlines()
    found = []
    for i, line in enumerate(lines):
        if re.match(r"^(FAIL|ERROR): ", line) and i > 0 and SEPARATOR.match(lines[i - 1].strip()):
            body = []
            for following in lines[i + 2:]:  # after the dashed line under the test's name
                if SEPARATOR.match(following.strip()):
                    break
                body.append(following)
            found.append((line.strip(), "\n".join(body).strip()))
    return found


def main(path: str) -> int:
    log = Path(path).read_text(encoding="utf-8", errors="replace")
    found = failures(log)
    if not found:
        tail = "\n".join(log.splitlines()[-60:])
        found = [("The build failed (the end of its output)", tail)]
    for title, text in found[:MAX_ANNOTATIONS]:
        print(f"::error title={_escape(title[:200], True)}::{_escape(text[-MAX_CHARS:])}")
    if len(found) > MAX_ANNOTATIONS:
        print(f"::error title=More failures::{len(found) - MAX_ANNOTATIONS} more - see the log.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
