"""Where the vault lives, and the (non-secret) memory of which vault was used last.

* Running from source: the default vault is ``<project>/data/vault.lpv``.
* Running as ``Local Password Vault.exe``: ``data\\vault.lpv`` next to the .exe
  (portable - the folder can live on a USB stick), or
  ``%APPDATA%\\Local Password Vault\\vault.lpv`` if the exe's folder isn't writable
  (e.g. it was copied into Program Files).

``%APPDATA%\\Local Password Vault\\config.json`` holds non-secret preferences: the
path of the last vault you unlocked (so the app reopens it even if the .exe is
moved), appearance settings and the window position. Nothing secret is stored there.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path

from . import APP_NAME

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def is_frozen() -> bool:
    """True when running as the PyInstaller-built .exe."""
    return bool(getattr(sys, "frozen", False))


def app_dir() -> Path:
    return Path(sys.executable).resolve().parent if is_frozen() else PROJECT_ROOT


def user_data_dir() -> Path:
    base = os.environ.get("APPDATA") or str(Path.home())
    return Path(base) / APP_NAME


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
    if _writable(base):
        return base / "data" / "vault.lpv"
    return user_data_dir() / "vault.lpv"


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
        CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
        tmp = CONFIG_PATH.with_name(CONFIG_PATH.name + ".tmp")
        tmp.write_text(json.dumps(config, indent=2), encoding="utf-8")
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
