"""Connect the browser extension to this app: Firefox, and Chrome / Edge / Opera (also Opera GX, Brave,
Chromium, Vivaldi).

Browsers find "native messaging hosts" through a small JSON manifest that names the program to start and the
only extension allowed to start it.

* Windows: the default value of ``HKEY_CURRENT_USER\\Software\\<browser>\\NativeMessagingHosts\\local_password_vault``
  in the registry is the path of the manifest, which is kept in the app's settings folder.
* Linux: the manifest itself goes into the browser's own folder, e.g.
  ``~/.mozilla/native-messaging-hosts/local_password_vault.json`` for Firefox and
  ``~/.config/google-chrome/NativeMessagingHosts/local_password_vault.json`` for Chrome.

Everything is per-user; no administrator rights are needed, and removing it undoes it completely.
"""

from __future__ import annotations

import json
import os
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
#: Linux: Firefox's folder (also used for Ubuntu's Firefox snap, through the desktop's browser portal).
FIREFOX_LINUX_DIR = ".mozilla/native-messaging-hosts"
#: Linux: the profile folders of Chrome and the browsers built on it, each with a NativeMessagingHosts folder.
CHROMIUM_LINUX_DIRS = (".config/google-chrome", ".config/chromium", ".config/microsoft-edge",
                       ".config/BraveSoftware/Brave-Browser", ".config/vivaldi", ".config/opera")
EXTENSIONS_DIR = appconfig.app_dir() / "browser-extension"
EXTENSION_DIR = EXTENSIONS_DIR / "firefox"
CHROME_EXTENSION_DIR = EXTENSIONS_DIR / "chrome"
LABELS = {FIREFOX: "Firefox", CHROMIUM: "Chrome / Edge / Opera"}  # Opera (also GX) uses Chrome's registration
IS_WINDOWS = sys.platform == "win32"
IS_LINUX = sys.platform.startswith("linux")


def _reg_paths(browser: str) -> tuple[str, ...]:
    return (REG_PATH,) if browser == FIREFOX else CHROMIUM_REG_PATHS


def _home() -> Path:
    return Path.home()


def _linux_dirs(browser: str, installed_only: bool = False) -> list[Path]:
    """Where the manifest goes on Linux. With installed_only, only the browsers that have been used here
    (their profile folder exists) - plus Chrome's, so there is always one."""
    home = _home()
    if browser == FIREFOX:
        return [home / FIREFOX_LINUX_DIR]
    folders = [home / root for root in CHROMIUM_LINUX_DIRS]
    if installed_only:
        folders = [f for f in folders if f.is_dir()] or folders[:1]
    return [f / "NativeMessagingHosts" for f in folders]


def manifest_path(browser: str = FIREFOX) -> Path:
    """Windows: the one manifest the registry points to. Linux: the first browser folder's manifest."""
    if not IS_WINDOWS:
        return _linux_dirs(browser, installed_only=True)[0] / f"{HOST_NAME}.json"
    name = f"{HOST_NAME}.json" if browser == FIREFOX else f"{HOST_NAME}_chromium.json"
    return appconfig.user_data_dir() / name


def current_program() -> Path | None:
    """The program the browser should start (only the built program can be started directly by a browser).
    For an AppImage that is the AppImage file itself: what runs is a temporary copy that moves every time."""
    if not appconfig.is_frozen():
        return None
    appimage = os.environ.get("APPIMAGE")
    if appimage and os.path.isfile(appimage):
        return Path(appimage).resolve()
    return Path(sys.executable).resolve()


def _registry():
    import winreg

    return winreg


def registered_manifest(browser: str = FIREFOX) -> Path | None:
    if IS_WINDOWS:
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
    if IS_LINUX:
        return next((d / f"{HOST_NAME}.json" for d in _linux_dirs(browser) if (d / f"{HOST_NAME}.json").is_file()),
                    None)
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
        "can_register": current is not None and (IS_WINDOWS or IS_LINUX),
    }


def _manifest_text(program: Path, browser: str) -> str:
    allowed = ({"allowed_extensions": [EXTENSION_ID]} if browser == FIREFOX
               else {"allowed_origins": [f"chrome-extension://{CHROME_EXTENSION_ID}/"]})
    return json.dumps({
        "name": HOST_NAME,
        "description": f"Local Password Vault - lets its {LABELS[browser]} extension fill your saved logins",
        "path": str(program),
        "type": "stdio",
        **allowed,
    }, indent=2)


def install(program: Path | None = None, manifest: Path | None = None, browser: str = FIREFOX) -> Path:
    """Write the host manifest and register it for the browser(s). Returns the manifest path."""
    program = Path(program or current_program() or "")
    if not program.name or not program.is_file():
        raise OSError(f"The browser can only start the built program ({appconfig.PROGRAM_NAME}) - run that, "
                      "not the source code.")
    text = _manifest_text(program, browser)
    if not IS_WINDOWS:
        if manifest is not None:
            targets = [Path(manifest)]
        else:
            # Leave out other copies first, so a browser can't keep starting an old program.
            uninstall(browser)
            targets = [d / f"{HOST_NAME}.json" for d in _linux_dirs(browser, installed_only=True)]
        for target in targets:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8")
        return targets[0]
    manifest = Path(manifest or manifest_path(browser))
    manifest.parent.mkdir(parents=True, exist_ok=True)
    manifest.write_text(text, encoding="utf-8")
    winreg = _registry()
    for reg_path in _reg_paths(browser):
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, reg_path) as key:
            winreg.SetValueEx(key, "", 0, winreg.REG_SZ, str(manifest))
    return manifest


def uninstall(browser: str = FIREFOX) -> None:
    if IS_WINDOWS:
        winreg = _registry()
        for reg_path in _reg_paths(browser):
            try:
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, reg_path)
            except OSError:
                pass
        targets = [manifest_path(browser)]
    else:
        targets = [d / f"{HOST_NAME}.json" for d in _linux_dirs(browser)]
    for target in targets:
        try:
            target.unlink()
        except OSError:
            pass


def refresh_if_moved() -> bool:
    """If a browser is connected to a program that no longer exists (the app was moved), point it at this one.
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
