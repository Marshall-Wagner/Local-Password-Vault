#!/usr/bin/env bash
# Builds the Linux version of Local Password Vault in this folder: a .deb, an .rpm (if rpmbuild is installed:
# sudo apt install rpm) and an AppImage (with appimagetool).
# Run it on the oldest system you want to support (Ubuntu 24.04); the result also runs on newer ones.
set -euo pipefail
cd "$(dirname "$0")"

missing=()
python3 -c 'import ensurepip, venv' 2>/dev/null || missing+=(python3-venv)
python3 -c 'import tkinter' 2>/dev/null || missing+=(python3-tk)
# PyInstaller bundles Python's shared library (libpython3.x.so), which comes with python3-dev.
soname=$(python3 -c 'import sysconfig; print(sysconfig.get_config_var("INSTSONAME") or "")' 2>/dev/null || true)
# (grep reads everything, not -q: stopping early would make ldconfig fail under pipefail.)
if [ -n "$soname" ] && ! /sbin/ldconfig -p 2>/dev/null | grep -F "$soname" >/dev/null; then missing+=(python3-dev); fi
command -v objdump >/dev/null || missing+=(binutils)
if ((${#missing[@]})); then
    echo "Install these first:  sudo apt install ${missing[*]}"
    exit 1
fi

VENV=.venv-linux  # separate from .venv, in case this folder is shared with Windows
if [ ! -x "$VENV/bin/python" ]; then
    echo "Setting up a Python environment in $VENV ..."
    python3 -m venv "$VENV"
fi

echo "Installing build tools ..."
"$VENV/bin/python" -m pip install --disable-pip-version-check -q -r requirements-build.txt

echo "Running tests ..."
if [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]; then
    "$VENV/bin/python" -m unittest discover -s tests -t .
elif command -v xvfb-run >/dev/null; then
    # No desktop (over SSH, or GitHub's build): a virtual screen, sized and coloured like a real one.
    xvfb-run -a -s "-screen 0 1920x1080x24" "$VENV/bin/python" -m unittest discover -s tests -t .
else
    echo "The tests open windows: run this in a desktop session, or install xvfb (sudo apt install xvfb)."
    exit 1
fi

echo "Building (this takes a minute) ..."
"$VENV/bin/python" packaging/build.py
