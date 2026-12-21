"""Double-click launcher (runs without a console window via pythonw)."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from pwvault.__main__ import main  # noqa: E402

main()
