"""Package the Linux build (made by build.py) as a .deb, an .rpm and an AppImage, written to the project folder.

* local-password-vault-<version>-linux-amd64.deb, for Ubuntu, Debian, Linux Mint and the like:
  sudo apt install ./local-password-vault-<version>-linux-amd64.deb
  The app goes to /usr/lib/local-password-vault (with the Chrome / Edge / Opera extension folder, for
  "Load unpacked"), the command local-password-vault to /usr/bin, and it gets an entry in the app menu.
  Made with dpkg-deb, which every Debian-based system has.
* local-password-vault-<version>-linux-x86_64.rpm, for Fedora (and the like), with the same files:
  sudo dnf install ./local-password-vault-<version>-linux-x86_64.rpm
  Made with rpmbuild, if it's installed (on Ubuntu: sudo apt install rpm); otherwise this is skipped.
* local-password-vault-<version>-linux-x86_64.AppImage, one file that runs on most Linux systems (also Arch,
  openSUSE...): make it executable and run it. Made with appimagetool, if it's installed (or APPIMAGETOOL
  names it); otherwise this is skipped with a note on where to get it.

Build on the oldest system you want to support (Ubuntu 24.04): the result runs there and on newer systems,
not on older ones.
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from pwvault import APP_NAME, __version__  # noqa: E402

LINUX_NAME = "local-password-vault"
BUILD = ROOT / "build"
LINUX_DIST = BUILD / "linux"
ICON_PNG = ROOT / "pwvault" / "gui" / "assets" / "vault.png"
CHROME_EXTENSION = ROOT / "browser-extension" / "chrome"
MAINTAINER = "Marshall Wagner <280161631+Marshall-Wagner@users.noreply.github.com>"
HOMEPAGE = "https://github.com/Marshall-Wagner/local-password-vault"
SUMMARY = "Offline, encrypted password manager"
DESCRIPTION = """\
Local Password Vault keeps your passwords in one encrypted file on this
computer (Argon2id and AES-256-GCM). No accounts, no cloud, no telemetry.
It checks password strength, makes strong passwords, shows 2FA codes, and
imports from and exports to Bitwarden and Proton Pass. Its browser extension
(Firefox, Chrome and Chrome-based browsers) fills logins, and the Android
app reads the same vault file."""
APPIMAGETOOL_URL = "https://github.com/AppImage/appimagetool/releases"


def desktop_entry(exec_path: str) -> str:
    # StartupWMClass matches the window's class (WINDOW_CLASS in pwvault/gui/app.py), so the dock shows this
    # entry's icon and name for the window.
    return (
        "[Desktop Entry]\n"
        "Type=Application\n"
        f"Name={APP_NAME}\n"
        f"Comment={SUMMARY}\n"
        f"Exec={exec_path}\n"
        f"Icon={LINUX_NAME}\n"
        "Terminal=false\n"
        "Categories=Utility;\n"
        "Keywords=password;passwords;vault;2FA;security;\n"
        "StartupWMClass=LocalPasswordVault\n"
    )


def _normalise_permissions(tree: Path) -> None:
    """Folders and programs 755, other files 644 (as Debian expects, whatever the build machine's umask)."""
    for path in [tree, *tree.rglob("*")]:
        if path.is_symlink():
            continue
        mode = path.stat().st_mode
        executable = path.is_dir() or mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        path.chmod(0o755 if executable else 0o644)


def _glibc_version() -> str:
    """e.g. "2.39" on Ubuntu 24.04: programs built here need at least this version."""
    return os.confstr("CS_GNU_LIBC_VERSION").split()[-1]


def _size_kib(tree: Path) -> int:
    return sum(p.lstat().st_size for p in tree.rglob("*") if p.is_file() or p.is_symlink()) // 1024 + 1


def _stage_install(stage: Path, bundle: Path) -> None:
    """The files the .deb and the .rpm install, under stage as if it were /: the app in
    /usr/lib/local-password-vault (with the Chrome / Edge / Opera extension folder, for "Load unpacked"), the
    command in /usr/bin, and the app menu entry with its icon. Each package adds the licence where its system
    keeps them."""
    lib = stage / "usr" / "lib" / LINUX_NAME
    shutil.copytree(bundle, lib, symlinks=True)
    if (CHROME_EXTENSION / "popup").is_dir():  # completed by build_extension.py
        shutil.copytree(CHROME_EXTENSION, lib / "browser-extension" / "chrome")
    (stage / "usr" / "bin").mkdir(parents=True)
    os.symlink(f"../lib/{LINUX_NAME}/{LINUX_NAME}", stage / "usr" / "bin" / LINUX_NAME)
    applications = stage / "usr" / "share" / "applications"
    applications.mkdir(parents=True)
    (applications / f"{LINUX_NAME}.desktop").write_text(desktop_entry(f"/usr/bin/{LINUX_NAME}"), encoding="utf-8")
    icons = stage / "usr" / "share" / "icons" / "hicolor" / "256x256" / "apps"
    icons.mkdir(parents=True)
    shutil.copy2(ICON_PNG, icons / f"{LINUX_NAME}.png")


def make_deb(bundle: Path) -> Path | None:
    if shutil.which("dpkg-deb") is None:
        print("Skipped the .deb: dpkg-deb isn't installed (it comes with Debian, Ubuntu and Mint).")
        return None
    architecture = subprocess.run(["dpkg", "--print-architecture"], capture_output=True, text=True,
                                  check=True).stdout.strip()
    stage = BUILD / "deb"
    shutil.rmtree(stage, ignore_errors=True)
    _stage_install(stage, bundle)
    docs = stage / "usr" / "share" / "doc" / LINUX_NAME
    docs.mkdir(parents=True)
    shutil.copy2(ROOT / "LICENSE", docs / "copyright")
    _normalise_permissions(stage)

    control = stage / "DEBIAN"
    control.mkdir()
    description = "\n".join(f" {line}" if line else " ." for line in DESCRIPTION.splitlines())
    (control / "control").write_text(
        f"Package: {LINUX_NAME}\n"
        f"Version: {__version__}\n"
        f"Architecture: {architecture}\n"
        f"Maintainer: {MAINTAINER}\n"
        f"Installed-Size: {_size_kib(stage)}\n"
        # The C library it was built against (the build machine's), and what Tk draws with: X11 (XWayland on
        # Wayland desktops). Every desktop install has these.
        f"Depends: libc6 (>= {_glibc_version()}), libx11-6, libxft2, libxss1, libfontconfig1\n"
        "Recommends: xdg-utils\n"
        "Suggests: wl-clipboard | xclip\n"
        "Section: utils\n"
        "Priority: optional\n"
        f"Homepage: {HOMEPAGE}\n"
        f"Description: {SUMMARY}\n{description}\n", encoding="utf-8")
    (control / "control").chmod(0o644)
    control.chmod(0o755)

    output = ROOT / f"{LINUX_NAME}-{__version__}-linux-{architecture}.deb"
    subprocess.run(["dpkg-deb", "--root-owner-group", "-Zxz", "--build", str(stage), str(output)], check=True)
    shutil.rmtree(stage, ignore_errors=True)
    return output


def needed_libraries(objdump_output: str) -> set[str]:
    """The shared libraries a program or library loads, from objdump -p's NEEDED lines."""
    return {line.split()[1] for line in objdump_output.splitlines()
            if line.strip().startswith("NEEDED") and len(line.split()) > 1}


def system_libraries(bundle: Path) -> list[str]:
    """The shared libraries the bundled programs load from the system instead of the bundle: what they need,
    less what PyInstaller copied in. That's only the ones that must match the system: the C library, libxcb."""
    bundled = {path.name for path in bundle.rglob("*")}
    needed: set[str] = set()
    for path in bundle.rglob("*"):
        if not path.is_file() or path.is_symlink():
            continue
        with path.open("rb") as file:
            if file.read(4) != b"\x7fELF":
                continue
        result = subprocess.run(["objdump", "-p", str(path)], capture_output=True, text=True)
        if result.returncode == 0:
            needed |= needed_libraries(result.stdout)
    return sorted(needed - bundled)


def rpm_spec(stage: Path, glibc: str, libraries: list[str], is_64bit: bool = sys.maxsize > 2**32) -> str:
    """The recipe rpmbuild makes the .rpm from: the files already staged (nothing to compile), and what they
    need from the system."""
    # Fedora names a library's package by what it provides, e.g. libxcb.so.1()(64bit).
    suffix = "()(64bit)" if is_64bit else ""
    lines = [
        f"Name: {LINUX_NAME}",
        f"Version: {__version__}",
        "Release: 1",
        f"Summary: {SUMMARY}",
        "License: MIT",
        f"URL: {HOMEPAGE}",
        f"Packager: {MAINTAINER}",
        # rpm would otherwise list every bundled library as something this package provides (so other
        # packages could be installed against these private copies), and add what they need itself. Off, and
        # the system libraries the bundle really uses are listed here instead.
        "AutoReqProv: no",
        f"Requires: glibc >= {glibc}",
        *(f"Requires: {library}{suffix}" for library in libraries),
        "Recommends: xdg-utils",
        "Suggests: (wl-clipboard or xclip)",
        "",
        # Leave the built programs as they are: stripping them (rpm's default) would cut off the Python code
        # PyInstaller appends to the program, and there's nothing to make debug packages from.
        "%global __os_install_post %{nil}",
        "%global __arch_install_post %{nil}",
        "%global debug_package %{nil}",
        "%global _build_id_links none",
        "%global _binary_payload w6.xzdio",
        "",
        "%description",
        DESCRIPTION,
        "",
        "%install",
        f'cp -a "{stage.as_posix()}/." "%{{buildroot}}/"',
        "",
        "%files",
        "%defattr(-,root,root,-)",
        f"/usr/lib/{LINUX_NAME}",
        f"/usr/bin/{LINUX_NAME}",
        f"/usr/share/applications/{LINUX_NAME}.desktop",
        f"/usr/share/icons/hicolor/256x256/apps/{LINUX_NAME}.png",
        f"%dir /usr/share/licenses/{LINUX_NAME}",
        f"%license /usr/share/licenses/{LINUX_NAME}/LICENSE",
        "",
    ]
    return "\n".join(lines)


def make_rpm(bundle: Path) -> Path | None:
    if shutil.which("rpmbuild") is None:
        print("Skipped the .rpm: rpmbuild isn't installed (on Ubuntu: sudo apt install rpm; on Fedora: "
              "sudo dnf install rpm-build).")
        return None
    arch = os.uname().machine
    libraries = system_libraries(bundle)
    print(f"The .rpm needs from the system: glibc >= {_glibc_version()}, {', '.join(libraries)}")
    output = ROOT / f"{LINUX_NAME}-{__version__}-linux-{arch}.rpm"
    # Worked on in a temporary folder: rpmbuild's settings can't hold a path with spaces in it.
    with tempfile.TemporaryDirectory(prefix="lpv-rpm-") as work:
        top = Path(work)
        for folder in ("BUILD", "BUILDROOT", "RPMS", "SOURCES", "SPECS", "SRPMS"):
            (top / folder).mkdir()
        stage = top / "stage"
        _stage_install(stage, bundle)
        licenses = stage / "usr" / "share" / "licenses" / LINUX_NAME
        licenses.mkdir(parents=True)
        shutil.copy2(ROOT / "LICENSE", licenses / "LICENSE")
        _normalise_permissions(stage)
        spec = top / "SPECS" / f"{LINUX_NAME}.spec"
        spec.write_text(rpm_spec(stage, _glibc_version(), libraries), encoding="utf-8")
        subprocess.run(["rpmbuild", "-bb", "--define", f"_topdir {top}", str(spec)], check=True)
        built = sorted((top / "RPMS").rglob("*.rpm"))
        if len(built) != 1:
            print(f"Expected one .rpm from rpmbuild, found: {[p.name for p in built]}")
            return None
        shutil.move(str(built[0]), output)
    return output


def _appimagetool() -> str | None:
    named = os.environ.get("APPIMAGETOOL")
    if named:
        return named
    for candidate in (shutil.which("appimagetool"), shutil.which("appimagetool-x86_64.AppImage"),
                      ROOT / "tools" / "appimagetool-x86_64.AppImage"):
        if candidate and Path(candidate).is_file():
            return str(candidate)
    return None


def make_appimage(bundle: Path) -> Path | None:
    tool = _appimagetool()
    if tool is None:
        print("Skipped the AppImage: appimagetool wasn't found. Download appimagetool-x86_64.AppImage from\n"
              f"  {APPIMAGETOOL_URL}\n"
              "into the tools folder (or set APPIMAGETOOL to its path), make it executable "
              "(chmod +x), and build again.")
        return None
    appdir = BUILD / "AppDir"
    shutil.rmtree(appdir, ignore_errors=True)
    shutil.copytree(bundle, appdir / "usr" / "lib" / LINUX_NAME, symlinks=True)
    apprun = appdir / "AppRun"
    apprun.write_text('#!/bin/sh\n'
                      '# The AppImage runtime sets APPIMAGE to the .AppImage file: the app connects browsers to that\n'
                      '# file, because this folder is a temporary mount that moves every time.\n'
                      'here="$(dirname "$(readlink -f "$0")")"\n'
                      f'exec "$here/usr/lib/{LINUX_NAME}/{LINUX_NAME}" "$@"\n', encoding="utf-8")
    (appdir / f"{LINUX_NAME}.desktop").write_text(desktop_entry(LINUX_NAME), encoding="utf-8")
    shutil.copy2(ICON_PNG, appdir / f"{LINUX_NAME}.png")
    shutil.copy2(ICON_PNG, appdir / ".DirIcon")
    _normalise_permissions(appdir)
    apprun.chmod(0o755)

    arch = os.uname().machine
    output = ROOT / f"{LINUX_NAME}-{__version__}-linux-{arch}.AppImage"
    command = [tool, "--no-appstream"]
    # The small program at the start of every AppImage. Without one given here, appimagetool downloads the
    # newest from the internet; the GitHub build gives it a pinned, checksum-verified copy instead.
    runtime = os.environ.get("APPIMAGE_RUNTIME") or str(ROOT / "tools" / f"runtime-{arch}")
    if Path(runtime).is_file():
        command += ["--runtime-file", runtime]
    # APPIMAGE_EXTRACT_AND_RUN lets appimagetool (itself an AppImage) run without FUSE.
    environment = {**os.environ, "ARCH": arch, "APPIMAGE_EXTRACT_AND_RUN": "1"}
    subprocess.run([*command, str(appdir), str(output)], check=True, env=environment)
    shutil.rmtree(appdir, ignore_errors=True)
    return output


def main(bundle: Path | None = None) -> int:
    bundle = Path(bundle or LINUX_DIST / LINUX_NAME)
    if not (bundle / LINUX_NAME).is_file():
        print(f"Build the app first (python packaging/build.py): {bundle / LINUX_NAME} is missing.")
        return 1
    made = [p for p in (make_deb(bundle), make_rpm(bundle), make_appimage(bundle)) if p is not None]
    print()
    for path in made:
        print(f"Made: {path}  ({path.stat().st_size / (1024 * 1024):.1f} MB)")
    return 0 if made else 1


if __name__ == "__main__":
    sys.exit(main())
