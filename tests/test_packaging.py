"""The Linux packages' recipes (packaging/package_linux.py). The packages themselves are built and installed
on Ubuntu and Fedora by the GitHub build."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "packaging"))

import package_linux  # noqa: E402

from pwvault import __version__  # noqa: E402

OBJDUMP_OUTPUT = """
local-password-vault:     file format elf64-x86-64

Dynamic Section:
  NEEDED               libdl.so.2
  NEEDED               libz.so.1
  NEEDED               libc.so.6
  RUNPATH              $ORIGIN
"""


class PackagingTests(unittest.TestCase):
    def test_needed_libraries(self):
        self.assertEqual(package_linux.needed_libraries(OBJDUMP_OUTPUT), {"libdl.so.2", "libz.so.1", "libc.so.6"})

    def test_system_libraries_leave_out_bundled_ones(self):
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp)
            (bundle / "local-password-vault").write_bytes(b"\x7fELF" + b"\0" * 60)
            (bundle / "_internal").mkdir()
            (bundle / "_internal" / "libz.so.1").write_bytes(b"\x7fELF" + b"\0" * 60)
            (bundle / "_internal" / "base_library.zip").write_bytes(b"PK\3\4")
            looked_at = []

            def objdump(command, **kwargs):
                looked_at.append(Path(command[-1]).name)
                return subprocess.CompletedProcess(command, 0, stdout=OBJDUMP_OUTPUT, stderr="")

            with mock.patch.object(package_linux.subprocess, "run", side_effect=objdump):
                libraries = package_linux.system_libraries(bundle)
        self.assertEqual(libraries, ["libc.so.6", "libdl.so.2"])  # libz.so.1 is in the bundle
        self.assertEqual(sorted(looked_at), ["libz.so.1", "local-password-vault"])  # only programs and libraries

    def test_rpm_spec(self):
        spec = package_linux.rpm_spec(Path("/tmp/stage"), "2.39", ["libc.so.6", "libxcb.so.1"])
        lines = spec.splitlines()
        self.assertIn(f"Version: {__version__}", lines)
        self.assertIn("License: MIT", lines)
        self.assertIn("AutoReqProv: no", lines)  # the bundled libraries aren't offered to other packages
        self.assertIn("Requires: glibc >= 2.39", lines)
        self.assertIn("Requires: libxcb.so.1()(64bit)", lines)
        self.assertIn("%global __os_install_post %{nil}", lines)  # not stripped: that breaks the program
        self.assertIn('cp -a "/tmp/stage/." "%{buildroot}/"', lines)
        for path in ("/usr/lib/local-password-vault", "/usr/bin/local-password-vault",
                     "/usr/share/applications/local-password-vault.desktop",
                     "/usr/share/icons/hicolor/256x256/apps/local-password-vault.png",
                     "%license /usr/share/licenses/local-password-vault/LICENSE"):
            self.assertIn(path, lines)
        # rpm would read a % in the description as a macro.
        self.assertNotIn("%", package_linux.DESCRIPTION)
        spec_32 = package_linux.rpm_spec(Path("/tmp/stage"), "2.39", ["libxcb.so.1"], is_64bit=False)
        self.assertIn("Requires: libxcb.so.1", spec_32.splitlines())

    def test_desktop_entry_matches_the_window(self):
        from pwvault.gui.app import WINDOW_CLASS

        entry = package_linux.desktop_entry("/usr/bin/local-password-vault")
        self.assertIn(f"StartupWMClass={WINDOW_CLASS}\n", entry)
        self.assertIn("Exec=/usr/bin/local-password-vault\n", entry)


if __name__ == "__main__":
    unittest.main()
