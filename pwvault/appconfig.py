"""Where the vault lives, and the (non-secret) memory of which vault was used last.

* Running from source: the default vault is ``<project>/data/vault.lpv``.
* Windows, running as ``Local Password Vault.exe``: ``data\\vault.lpv`` next to the .exe
  (portable - the folder can live on a USB stick), or
  ``%APPDATA%\\Local Password Vault\\vault.lpv`` if the exe's folder isn't writable
  (e.g. it was copied into Program Files).
* Linux, running the built ``local-password-vault`` program: ``~/.local/share/local-password-vault/vault.lpv``
  (the usual place for an app's data), or ``data/vault.lpv`` next to the program (the .AppImage file) if that
  folder exists (portable, as on Windows).

``config.json`` holds non-secret preferences: the path of the last vault you unlocked (so the app reopens it
even if the program is moved), appearance settings and the window position. Nothing secret is stored there.
It is in ``%APPDATA%\\Local Password Vault`` on Windows and ``~/.config/local-password-vault`` on Linux.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from . import APP_NAME

PROJECT_ROOT = Path(__file__).resolve().parent.parent
IS_WINDOWS = sys.platform == "win32"
#: The built program's file name, for messages.
PROGRAM_NAME = "Local Password Vault.exe" if IS_WINDOWS else "local-password-vault"
LINUX_NAME = "local-password-vault"  # folder names on Linux, which avoids spaces there


def is_frozen() -> bool:
    """True when running as the PyInstaller-built program."""
    return bool(getattr(sys, "frozen", False))


def app_dir() -> Path:
    """The folder the app's program is in. For an AppImage that is the folder with the .AppImage file
    (APPIMAGE names it): what runs is a temporary, read-only copy."""
    if not is_frozen():
        return PROJECT_ROOT
    appimage = os.environ.get("APPIMAGE")
    if appimage and os.path.isfile(appimage):
        return Path(appimage).resolve().parent
    return Path(sys.executable).resolve().parent


def _xdg(variable: str, fallback: str) -> Path:
    value = os.environ.get(variable, "")
    return Path(value) if os.path.isabs(value) else Path.home() / fallback


def user_data_dir() -> Path:
    """Settings (config.json), the browser connection files on Windows, and the fallback vault folder."""
    if IS_WINDOWS:
        base = os.environ.get("APPDATA") or str(Path.home())
        return Path(base) / APP_NAME
    return _xdg("XDG_CONFIG_HOME", ".config") / LINUX_NAME


def linux_data_dir() -> Path:
    return _xdg("XDG_DATA_HOME", ".local/share") / LINUX_NAME


def open_path(path: Path) -> None:
    """Show a folder (or open a file) in the system's file manager."""
    if IS_WINDOWS:
        os.startfile(path)  # noqa: S606 - our own folder
    else:
        subprocess.Popen(["xdg-open", str(path)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


#: LOCAL_PASSWORD_VAULT_CONFIG points the app (and the Firefox helper it starts) at another config file - for tests.
CONFIG_PATH = Path(os.environ["LOCAL_PASSWORD_VAULT_CONFIG"]) if os.environ.get("LOCAL_PASSWORD_VAULT_CONFIG") \
    else user_data_dir() / "config.json"


def _writable(directory: Path) -> bool:
    try:
        with tempfile.TemporaryFile(dir=directory):
            return True
    except OSError:
        return False


def default_vault_path() -> Path:
    base = app_dir()
    if IS_WINDOWS or not is_frozen():
        if _writable(base):
            return base / "data" / "vault.lpv"
        return user_data_dir() / "vault.lpv"
    portable = base / "data"
    if portable.is_dir() and _writable(portable):
        return portable / "vault.lpv"
    return linux_data_dir() / "vault.lpv"


def load_config() -> dict:
    try:
        data = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def update_config(**values) -> None:
    """Merge ``values`` into config.json (best effort - never fails the caller)."""
    try:
        config = load_config()
        config.update(values)
        CONFIG_PATH.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        tmp = CONFIG_PATH.with_name(CONFIG_PATH.name + ".tmp")
        # Readable only by you on Linux (Windows keeps it private through the user profile's permissions).
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            file.write(json.dumps(config, indent=2))
        os.replace(tmp, CONFIG_PATH)
    except OSError:
        pass


def load_section(name: str) -> dict:
    """A dict-valued entry of config.json, e.g. "appearance" or "window"."""
    value = load_config().get(name)
    return value if isinstance(value, dict) else {}


def remembered_vault() -> Path | None:
    value = load_config().get("last_vault")
    if isinstance(value, str) and value:
        path = Path(value)
        if path.is_file():
            return path
    return None


def remember_vault(path: Path) -> None:
    """Record the vault that was just unlocked."""
    update_config(last_vault=str(Path(path).resolve()))


def initial_vault_path(cli_path: Path | None) -> Path:
    """--vault argument > last vault used (if it still exists) > default location."""
    if cli_path is not None:
        return cli_path
    return remembered_vault() or default_vault_path()
