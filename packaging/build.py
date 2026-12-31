"""Build the app for the system this runs on.

* Windows: "Local Password Vault.exe", a single, self-contained executable. Run it through build_exe.bat,
  which sets up the environment and runs the tests first. The finished .exe is written to the project folder,
  next to the data\\ folder, so it opens the same vault as the source version.
* Linux: a .deb, an .rpm and an AppImage in the project folder (see package_linux.py). Run it through
  build_linux.sh, which does the same setup and tests first.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from pwvault import APP_NAME, __version__  # noqa: E402

BUILD = ROOT / "build"
ICON = ROOT / "pwvault" / "gui" / "assets" / "vault.ico"
SUFFIXES = ROOT / "pwvault" / "public_suffixes.txt"
ENTRY = ROOT / "Password Vault.pyw"
EXE = ROOT / f"{APP_NAME}.exe"


def write_version_file() -> Path:
    """Windows 'Properties > Details' metadata for the exe."""
    parts = [int(p) for p in __version__.split(".")] + [0] * 4
    numbers = tuple(parts[:4])
    text = f"""VSVersionInfo(
  ffi=FixedFileInfo(filevers={numbers}, prodvers={numbers}, mask=0x3f, flags=0x0, OS=0x40004,
                    fileType=0x1, subtype=0x0, date=(0, 0)),
  kids=[
    StringFileInfo([StringTable('040904B0', [
      StringStruct('FileDescription', '{APP_NAME}'),
      StringStruct('FileVersion', '{__version__}'),
      StringStruct('InternalName', '{APP_NAME}'),
      StringStruct('LegalCopyright', 'Copyright (c) 2026 Marshall Wagner'),
      StringStruct('OriginalFilename', '{APP_NAME}.exe'),
      StringStruct('ProductName', '{APP_NAME}'),
      StringStruct('ProductVersion', '{__version__}')])]),
    VarFileInfo([VarStruct('Translation', [1033, 1200])])
  ]
)
"""
    path = BUILD / "version_info.txt"
    path.write_text(text, encoding="utf-8")
    return path


def main() -> int:
    if sys.platform == "win32":
        return build_windows()
    if sys.platform.startswith("linux"):
        return build_linux()
    print("Builds are made on Windows (the .exe) or Linux (the .deb, the .rpm and the AppImage).")
    return 1


def build_linux() -> int:
    """The app as a folder (build/linux/local-password-vault), then the packages made from it.

    A folder rather than one self-extracting file: it starts faster (it isn't unpacked into /tmp at every
    start), which matters most for the browser extension's helper, and an AppImage is already one file.
    """
    import PyInstaller.__main__

    from package_linux import LINUX_DIST, LINUX_NAME, main as package_linux

    BUILD.mkdir(exist_ok=True)
    shutil.rmtree(LINUX_DIST, ignore_errors=True)
    PyInstaller.__main__.run([
        str(ENTRY),
        "--name", LINUX_NAME,
        "--onedir",
        "--noconfirm",
        "--clean",
        "--add-data", f"{ICON.with_suffix('.png')}{os.pathsep}pwvault/gui/assets",  # window icon at runtime
        "--add-data", f"{SUFFIXES}{os.pathsep}pwvault",  # Public Suffix List for matching logins to websites
        "--distpath", str(LINUX_DIST),
        "--workpath", str(BUILD / "work"),
        "--specpath", str(BUILD),
    ])
    shutil.rmtree(BUILD / "work", ignore_errors=True)
    program = LINUX_DIST / LINUX_NAME / LINUX_NAME
    print(f"\nBuilt: {program.parent}")

    print("Self-test of the built program ...", end=" ", flush=True)
    code = subprocess.run([str(program), "--self-test"], timeout=120).returncode
    if code != 0:
        print(f"FAILED (exit code {code})")
        return 1
    print("passed")

    from build_extension import main as build_extension

    build_extension()  # also completes browser-extension/chrome, which the .deb includes
    return package_linux(program.parent)


def build_windows() -> int:
    """``--dist DIR`` builds into another folder (e.g. to test while the real exe is running)."""
    import PyInstaller.__main__

    global EXE
    dist = ROOT
    if "--dist" in sys.argv:
        dist = Path(sys.argv[sys.argv.index("--dist") + 1]).resolve()
        dist.mkdir(parents=True, exist_ok=True)
        EXE = dist / f"{APP_NAME}.exe"
    BUILD.mkdir(exist_ok=True)
    version_file = write_version_file()
    PyInstaller.__main__.run([
        str(ENTRY),
        "--name", APP_NAME,
        "--onefile",            # one self-contained .exe
        "--windowed",           # GUI app: no console window
        "--noconfirm",
        "--clean",
        "--icon", str(ICON),
        "--version-file", str(version_file),
        "--add-data", f"{ICON}{os.pathsep}pwvault/gui/assets",  # window icon at runtime
        "--add-data", f"{SUFFIXES}{os.pathsep}pwvault",  # Public Suffix List for matching logins to websites
        "--distpath", str(dist),
        "--workpath", str(BUILD / "work"),
        "--specpath", str(BUILD),
    ])
    shutil.rmtree(BUILD / "work", ignore_errors=True)
    size = EXE.stat().st_size / (1024 * 1024)
    print(f"\nBuilt: {EXE}  ({size:.1f} MB)")

    # Prove the packaged exe can really create, encrypt and unlock a vault.
    print("Self-test of the built exe ...", end=" ", flush=True)
    code = subprocess.run([str(EXE), "--self-test"], timeout=120).returncode
    if code != 0:
        print(f"FAILED (exit code {code})")
        return 1
    print("passed")

    # The Firefox extension's upload-ready .zip (for signing at addons.mozilla.org).
    from build_extension import main as build_extension

    build_extension()
    return 0


if __name__ == "__main__":
    sys.exit(main())
