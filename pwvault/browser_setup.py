"""Connect the browser extension to this app (Windows): Firefox, and Chrome / Edge / Opera (also Opera GX,
Brave, Chromium).

Browsers find "native messaging hosts" through the registry: the default value of
``HKEY_CURRENT_USER\\Software\\<browser>\\NativeMessagingHosts\\local_password_vault`` is the path of a
small JSON manifest that names the program to start and the only extension allowed to start it.
Everything is per-user; no administrator rights are needed, and removing it undoes it completely.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from . import appconfig
from .nativehost import CHROME_EXTENSION_ID, EXTENSION_ID, HOST_NAME

FIREFOX, CHROMIUM = "firefox", "chromium"
REG_PATH = rf"Software\Mozilla\NativeMessagingHosts\{HOST_NAME}"
CHROMIUM_REG_PATHS = (
    rf"Software\Google\Chrome\NativeMessagingHosts\{HOST_NAME}",
    rf"Software\Microsoft\Edge\NativeMessagingHosts\{HOST_NAME}",
    rf"Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\{HOST_NAME}",
    rf"Software\Chromium\NativeMessagingHosts\{HOST_NAME}",
)
EXTENSIONS_DIR = appconfig.app_dir() / "browser-extension"
EXTENSION_DIR = EXTENSIONS_DIR / "firefox"
CHROME_EXTENSION_DIR = EXTENSIONS_DIR / "chrome"
LABELS = {FIREFOX: "Firefox", CHROMIUM: "Chrome / Edge / Opera"}  # Opera (also GX) uses Chrome's registration


def _reg_paths(browser: str) -> tuple[str, ...]:
    return (REG_PATH,) if browser == FIREFOX else CHROMIUM_REG_PATHS


def manifest_path(browser: str = FIREFOX) -> Path:
    name = f"{HOST_NAME}.json" if browser == FIREFOX else f"{HOST_NAME}_chromium.json"
    return appconfig.user_data_dir() / name


def current_program() -> Path | None:
    """The exe the browser should start (only the built .exe can be started directly by a browser)."""
    return Path(sys.executable).resolve() if appconfig.is_frozen() else None


def _registry():
    import winreg

    return winreg


def registered_manifest(browser: str = FIREFOX) -> Path | None:
    if sys.platform != "win32":
        return None
    winreg = _registry()
    for reg_path in _reg_paths(browser):
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, reg_path) as key:
                value, _type = winreg.QueryValueEx(key, "")
        except OSError:
            continue
        if value:
            return Path(value)
    return None


def registered_program(browser: str = FIREFOX) -> Path | None:
    manifest = registered_manifest(browser)
    if manifest is None:
        return None
    try:
        data = json.loads(manifest.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return Path(data["path"]) if isinstance(data, dict) and isinstance(data.get("path"), str) else None


def status(browser: str = FIREFOX) -> dict:
    program = registered_program(browser)
    current = current_program()
    return {
        "registered": program is not None,
        "program": program,
        "program_exists": bool(program and program.is_file()),
        "points_here": bool(program and current and program == current),
        "can_register": current is not None and sys.platform == "win32",
    }


def install(program: Path | None = None, manifest: Path | None = None, browser: str = FIREFOX) -> Path:
    """Write the host manifest and register it for the browser(s). Returns the manifest path."""
    program = Path(program or current_program() or "")
    if not program.name or not program.is_file():
        raise OSError("The browser can only start the built Local Password Vault.exe - run the .exe, not the source.")
    manifest = Path(manifest or manifest_path(browser))
    manifest.parent.mkdir(parents=True, exist_ok=True)
    allowed = ({"allowed_extensions": [EXTENSION_ID]} if browser == FIREFOX
               else {"allowed_origins": [f"chrome-extension://{CHROME_EXTENSION_ID}/"]})
    manifest.write_text(json.dumps({
        "name": HOST_NAME,
        "description": f"Local Password Vault - lets its {LABELS[browser]} extension fill your saved logins",
        "path": str(program),
        "type": "stdio",
        **allowed,
    }, indent=2), encoding="utf-8")
    winreg = _registry()
    for reg_path in _reg_paths(browser):
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, reg_path) as key:
            winreg.SetValueEx(key, "", 0, winreg.REG_SZ, str(manifest))
    return manifest


def uninstall(browser: str = FIREFOX) -> None:
    if sys.platform == "win32":
        winreg = _registry()
        for reg_path in _reg_paths(browser):
            try:
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, reg_path)
            except OSError:
                pass
    try:
        manifest_path(browser).unlink()
    except OSError:
        pass


def refresh_if_moved() -> bool:
    """If a browser is connected to an exe that no longer exists (the app was moved), point it at this one.
    Another copy that still exists (a test build, a USB copy) keeps the connection. True if updated."""
    updated = False
    for browser in (FIREFOX, CHROMIUM):
        s = status(browser)
        if s["registered"] and s["can_register"] and not s["points_here"] and not s["program_exists"]:
            try:
                install(browser=browser)
                updated = True
            except OSError:
                pass
    return updated
