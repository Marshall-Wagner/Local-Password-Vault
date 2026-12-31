"""Helper for the browser extension ("native messaging host") in Firefox, Chrome and Edge.

The browser starts the app's program (``Local Password Vault.exe``, ``local-password-vault`` on Linux) with
the extension's ID when the extension connects, and
the two exchange JSON messages over stdin/stdout (each prefixed with its length as a 4-byte little-endian
integer). Only the extension named in the host manifest may start it (the browser enforces this); web
pages can never talk to it.

The helper opens the same vault file as the app, with the master password (or the PIN, once the master
password has been entered), and answers the extension's requests. Secrets are only sent when the
extension asks to fill a page the item belongs to (or the user picked the item themselves), and copied
values go on the clipboard the same way the app copies them (marked to be kept out of clipboard history, and
cleared after the vault's "clear clipboard" delay). The vault locks itself after the vault's auto-lock
time without requests, and when the browser closes (the helper exits with it).
"""

from __future__ import annotations

import copy
import json
import os
import queue
import struct
import sys
import threading
import time
from pathlib import Path
from typing import BinaryIO
from urllib.parse import urlsplit

from . import APP_NAME, __version__, appconfig, crypto, entropy, pinlock, sitematch, totp
from .generator import GeneratorOptions, generate_password, generator_entropy_bits
from .models import Entry
from .storage import Vault

HOST_NAME = "local_password_vault"
EXTENSION_ID = "local-password-vault@lpv-extension"  # Firefox
#: Chrome / Edge: fixed by the public key in browser-extension/chrome/manifest.json.
CHROME_EXTENSION_ID = "eghdkjoabemadhhddafjkobojaabelcg"
MAX_INCOMING = 1024 * 1024  # requests are small
MAX_OUTGOING = 1024 * 1024 - 1  # Firefox's limit for messages to the extension
MAX_ITEMS = 300


class HostError(Exception):
    def __init__(self, message: str, code: str = "error"):
        super().__init__(message)
        self.code = code


# --------------------------------------------------------------------- framing
def read_message(stream: BinaryIO) -> dict | None:
    """The next message, or None when Firefox closed the connection."""
    header = _read_exact(stream, 4)
    if header is None:
        return None
    (length,) = struct.unpack("<I", header)
    if length > MAX_INCOMING:
        raise HostError("Message too large")
    data = _read_exact(stream, length)
    if data is None:
        return None
    message = json.loads(data.decode("utf-8"))
    if not isinstance(message, dict):
        raise HostError("Bad message")
    return message


def _read_exact(stream: BinaryIO, n: int) -> bytes | None:
    chunks, remaining = [], n
    while remaining:
        chunk = stream.read(remaining)
        if not chunk:
            return None
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def write_message(stream: BinaryIO, message: dict) -> None:
    data = json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(data) > MAX_OUTGOING:
        data = json.dumps({"id": message.get("id"), "ok": False, "error": "The answer was too large.",
                           "code": "too_large"}).encode("utf-8")
    stream.write(struct.pack("<I", len(data)) + data)
    stream.flush()


# ------------------------------------------------------------------- clipboard
class HostClipboard:
    """Copies on a dedicated thread and clears again later.

    Windows: the clipboard wants one owner thread, and what is copied stays there after the program exits.
    Linux: the clipboard's content belongs to the program that copied it, for as long as it runs, so a hidden
    Tk window on this thread holds it. The helper runs while the browser keeps the extension connected.
    """

    def __init__(self):
        self._jobs: queue.Queue = queue.Queue()
        self._thread = threading.Thread(target=self._run, name="clipboard", daemon=True)
        self._thread.start()

    def copy(self, text: str, clear_after: int) -> None:
        """Raises OSError if the clipboard can't be used."""
        done: queue.Queue = queue.Queue(maxsize=1)
        self._jobs.put(("copy", text, clear_after, done))
        try:
            error = done.get(timeout=5)
        except queue.Empty:
            error = "The clipboard didn't respond."
        if error:
            raise OSError(error)

    def clear_now(self) -> None:
        self._jobs.put(("clear", None, 0, None))

    def stop(self) -> None:
        self._jobs.put(("stop", None, 0, None))
        self._thread.join(timeout=2)

    def _run(self) -> None:
        if sys.platform == "win32":
            self._run_windows()
        else:
            self._run_tk()

    def _run_windows(self) -> None:
        from .clipboard import win_clear, win_sequence, win_set_text

        sequence, deadline = None, None
        while True:
            timeout = None if deadline is None else max(0.0, deadline - time.monotonic())
            try:
                action, text, clear_after, done = self._jobs.get(timeout=timeout)
            except queue.Empty:
                action, text, clear_after, done = "clear", None, 0, None
            try:
                if action == "copy":
                    sequence = win_set_text(text)
                    deadline = time.monotonic() + clear_after if clear_after > 0 else None
                    done.put(None)
                    continue
                # Clear only if the clipboard still holds what we put there.
                if sequence is not None and win_sequence() == sequence:
                    win_clear()
            except OSError as exc:
                if done is not None:
                    done.put(str(exc) or "The clipboard is in use by another program.")
                    continue
            sequence, deadline = None, None
            if action == "stop":
                return

    def _run_tk(self) -> None:
        import hashlib
        import tkinter as tk

        from .clipboard import tk_copy_secret

        root = None
        digest, deadline = None, None
        while True:
            holding = digest is not None and root is not None and _clipboard_digest(root) == digest
            if holding:
                try:
                    root.update()  # answer programs asking for the clipboard's content (pasting)
                except tk.TclError:
                    holding = False
            if not holding:
                digest = None
            timeout = 0.05 if holding else None
            if deadline is not None:
                remaining = max(0.0, deadline - time.monotonic())
                timeout = remaining if timeout is None else min(timeout, remaining)
            try:
                action, text, clear_after, done = self._jobs.get(timeout=timeout)
            except queue.Empty:
                if deadline is None or time.monotonic() < deadline:
                    continue
                action, text, clear_after, done = "clear", None, 0, None
            if action == "copy":
                try:
                    if root is None:
                        root = tk.Tk()
                        root.withdraw()
                    tk_copy_secret(root, text)
                    root.update()
                    digest = hashlib.sha256(text.encode("utf-8")).digest()
                    deadline = time.monotonic() + clear_after if clear_after > 0 else None
                    done.put(None)
                except (tk.TclError, RuntimeError):
                    done.put("Copying needs the desktop's clipboard, which this helper can't reach.")
                continue
            # Clear only if the clipboard still holds what we put there.
            if digest is not None and root is not None and _clipboard_digest(root) == digest:
                try:
                    root.clipboard_clear()
                    root.update()
                except tk.TclError:
                    pass
            digest, deadline = None, None
            if action == "stop":
                if root is not None:
                    try:
                        root.destroy()
                    except tk.TclError:
                        pass
                return


def _clipboard_digest(root) -> bytes | None:
    """SHA-256 of the clipboard's text (Tk answers locally while the clipboard is still ours)."""
    import hashlib

    try:
        return hashlib.sha256(root.clipboard_get().encode("utf-8")).digest()
    except Exception:  # tk.TclError: empty, or not text
        return None


# --------------------------------------------------------------------- session
class HostSession:
    ACTIONS = ("status", "unlock", "unlock_pin", "lock", "list", "item", "fill", "copy", "copy_text", "totp",
               "generate", "check_login", "save_login", "add_site")

    def __init__(self, vault_path: Path | None = None, clipboard: HostClipboard | None = None,
                 clock=time.monotonic):
        # Without a fixed path, the helper follows the app: it uses the vault file the app opened last.
        self._follows_app = vault_path is None
        self.vault_path = Path(vault_path) if vault_path else appconfig.initial_vault_path(None)
        self.vault: Vault | None = None
        self.pin_lock: pinlock.PinLock | None = None
        self.clipboard = clipboard
        self._clock = clock
        self._last_activity = clock()
        self._lock = threading.Lock()
        self._failures = 0

    # -- plumbing
    def handle(self, message: dict) -> dict:
        action = message.get("action")
        if action == "unlock":
            # Unlock runs in two phases so the slow parts (Argon2id derivation and the guess-slowdown
            # sleep) happen *outside* the lock: the watchdog needs the lock for idle auto-lock, and
            # another request (or the app switching vaults) may change the state meanwhile.
            reply: dict = {"id": message.get("id")}
            vault = None
            try:
                with self._lock:
                    if action not in self.ACTIONS:
                        raise HostError(f"Unknown request: {action!r}")
                    self._follow_app()
                    self._auto_lock()
                    password = str(message.get("password", ""))
                    if not password:
                        raise HostError("Enter your master password.")
                    path = self.vault_path  # _follow_app may have switched it to the app's vault
                    failures = self._failures
                # After 3 wrong passwords every further attempt waits first (2, 4, 8... up to 30 s), like the
                # app, so guessing stays slow. Requests are handled one at a time, so attempts can't overlap.
                if failures >= 3:
                    time.sleep(min(2 ** (failures - 2), 30))
                try:
                    vault = Vault.unlock(path, password)  # Argon2id with 256 MiB: about a second
                except crypto.WrongPasswordError:
                    with self._lock:
                        self._failures += 1
                    raise HostError("Incorrect master password.", "wrong_password") from None
                except FileNotFoundError:
                    raise HostError("No vault found. Create one in the Local Password Vault app first.",
                                    "no_vault") from None
                except crypto.VaultCryptoError as exc:
                    raise HostError(f"Could not open the vault: {exc}") from None
                with self._lock:
                    reply.update(self._install_unlock(vault, path))
                vault = None  # installed; the vault owns the key from here on
                reply["ok"] = True
            except HostError as exc:
                reply.update(ok=False, error=str(exc), code=exc.code)
            except Exception as exc:  # never crash the helper over one request
                reply.update(ok=False, error=f"{type(exc).__name__}: {exc}", code="error")
            finally:
                if vault is not None:
                    vault.lock()  # derivation succeeded but the install failed: wipe the key
            return reply
        with self._lock:
            reply = {"id": message.get("id")}
            try:
                if action not in self.ACTIONS:
                    raise HostError(f"Unknown request: {action!r}")
                self._follow_app()
                self._auto_lock()
                # Background checks (the toolbar badge, sign-in checks) don't keep the vault unlocked.
                if action not in ("status", "lock") and not message.get("passive"):
                    self._last_activity = self._clock()
                reply.update(getattr(self, "_do_" + action)(message) or {})
                reply["ok"] = True
            except HostError as exc:
                reply.update(ok=False, error=str(exc), code=exc.code)
            except Exception as exc:  # never crash the helper over one request
                reply.update(ok=False, error=f"{type(exc).__name__}: {exc}", code="error")
            return reply

    def _install_unlock(self, vault: Vault, path: Path) -> dict:
        """Install a vault derived outside the lock. If the vault path changed meanwhile (the app
        switched files, or another unlock replaced it), discard this one so a stale key isn't kept."""
        if os.path.normcase(os.path.abspath(path)) != os.path.normcase(os.path.abspath(self.vault_path)):
            vault.lock()
            raise HostError("The app switched to another vault. Unlock again.", "locked")
        self._failures = 0
        self._close_vault()
        self.vault = vault
        self._arm_pin(vault)
        self._last_activity = self._clock()
        return self._do_status({})

    def check_idle(self) -> None:
        """Called periodically by the watchdog thread."""
        with self._lock:
            self._auto_lock()

    def _auto_lock(self) -> None:
        if self.vault is None:
            return
        minutes = int(self.vault.settings.get("auto_lock_minutes", 5) or 0)
        if minutes and self._clock() - self._last_activity > minutes * 60:
            self._close_vault()

    def _close_vault(self) -> None:
        if self.vault is not None:
            self.vault.lock()
            self.vault = None
        entropy.clear_cache()

    def _forget_pin(self) -> None:
        if self.pin_lock is not None:
            self.pin_lock.wipe()
            self.pin_lock = None

    def close(self) -> None:
        with self._lock:
            self._close_vault()
            self._forget_pin()

    def _follow_app(self) -> None:
        """If the app switched to another vault file since, lock and use that one."""
        if not self._follows_app:
            return
        try:
            path = appconfig.initial_vault_path(None)
        except OSError:
            return
        if os.path.normcase(os.path.abspath(path)) != os.path.normcase(os.path.abspath(self.vault_path)):
            self._close_vault()
            self.vault_path = Path(path)
            self._failures = 0  # failed attempts were for the previous vault, not this one

    def _vault(self) -> Vault:
        if self.vault is None:
            raise HostError("The vault is locked.", "locked")
        try:
            self.vault.reload_if_changed()  # the app (or another device's copy) may have saved meanwhile
        except crypto.WrongPasswordError:
            self._close_vault()
            raise HostError("The vault's master password was changed. Unlock it again.", "locked") from None
        except crypto.VaultCryptoError as exc:
            self._close_vault()
            raise HostError(f"The vault file can't be read any more: {exc}", "locked") from None
        return self.vault

    def _entry(self, message: dict) -> Entry:
        entry = self._vault().get_entry(str(message.get("item", "")))
        if entry is None:
            raise HostError("That item no longer exists.", "not_found")
        return entry

    @staticmethod
    def _summary(e: Entry) -> dict:
        return {"id": e.id, "title": e.title, "username": e.login_name, "site": sitematch.hostname(e.primary_url),
                "folder": e.folder, "type": e.item_type, "has_password": bool(e.password),
                "has_totp": totp.is_valid(e.totp)}

    # -- actions
    def _do_status(self, _m) -> dict:
        exists = self.vault_path.is_file()
        state = "unlocked" if self.vault is not None else ("locked" if exists else "no_vault")
        return {"state": state, "vault": self.vault_path.name, "version": __version__, "app": APP_NAME,
                "pin": self.vault is None and self.pin_lock is not None and self.pin_lock.matches(self.vault_path),
                "theme": theme_colors()}

    # `unlock` is handled by `handle()` itself (two phases, slow parts outside the lock)
    # and installed by `_install_unlock()`, not by a `_do_unlock` here.

    def _arm_pin(self, vault: Vault) -> None:
        """Same as the app: if a PIN is set for this vault, PIN unlock works after this master unlock."""
        self._forget_pin()
        sealed = pinlock.load_sealed(vault.path)
        if sealed is None:
            return
        key = vault.key_copy()
        try:
            pin = pinlock.unseal_pin(sealed, key)
            if pin is not None:
                self.pin_lock = pinlock.PinLock.create(pin, key, vault.path)
        finally:
            crypto.wipe(key)

    def _do_unlock_pin(self, m) -> dict:
        if self.pin_lock is None or not self.pin_lock.matches(self.vault_path):
            raise HostError("Enter your master password.", "pin_unavailable")
        try:
            key = self.pin_lock.open(str(m.get("pin", "")))
        except pinlock.WrongPinError as exc:
            raise HostError(str(exc), "wrong_pin") from None
        except pinlock.PinLockedOutError as exc:
            self._forget_pin()
            raise HostError(str(exc), "pin_unavailable") from None
        try:
            self.vault = Vault.unlock_with_key(self.vault_path, key)
        except crypto.WrongPasswordError:
            self._forget_pin()
            raise HostError("The vault's master password was changed. Enter it to unlock.", "pin_unavailable") from None
        except (OSError, crypto.VaultCryptoError) as exc:
            raise HostError(f"Could not open the vault: {exc}") from None
        finally:
            crypto.wipe(key)
        return self._do_status({})

    def _do_lock(self, _m) -> dict:
        self._close_vault()
        if self.clipboard is not None:
            self.clipboard.clear_now()
        return self._do_status({})

    def _do_list(self, m) -> dict:
        vault = self._vault()
        url = str(m.get("url", ""))
        query = str(m.get("query", ""))
        matches = sitematch.matching_entries(vault.entries, url) if url else []
        others = sorted((e for e in vault.entries if e.matches(query) and e not in matches), key=lambda e: e.title.lower())
        return {"site": sitematch.site_of(url) if url else "", "matches": [self._summary(e) for e in matches],
                "items": [self._summary(e) for e in others[:MAX_ITEMS]], "total": len(vault.entries)}

    def _do_item(self, m) -> dict:
        e = self._entry(m)
        url = str(m.get("url", ""))
        return {"item": {**self._summary(e), "email": e.email, "urls": e.urls, "notes": e.notes,
                         "fields": [{"name": f.name, "value": "" if f.hidden else f.value, "hidden": f.hidden}
                                    for f in e.custom_fields],
                         "on_this_site": bool(url) and sitematch.entry_matches(e, url)}}

    def _do_add_site(self, m) -> dict:
        """Save the page's address in an item, so it's suggested (and filled) on that site from now on.
        The extension sends the tab's real address, never one from a web page."""
        e = self._entry(m)
        url = str(m.get("url", ""))
        site = sitematch.site_of(url)
        if not site or "://" not in url:
            raise HostError("This page isn't a website, so there's nothing to add.")
        if sitematch.entry_matches(e, url):
            return {"added": False, "site": site}
        address = _page_address(url)
        changed = copy.deepcopy(e)  # if saving fails, the item in memory still matches the file
        changed.urls.append(address)
        self._vault().update_entry(changed)
        return {"added": True, "site": site, "url": address}

    def _do_fill(self, m) -> dict:
        """Login details for filling a page. Only for the page's own site unless the user picked the item."""
        e = self._entry(m)
        url = str(m.get("url", ""))
        if not sitematch.entry_matches(e, url) and not m.get("confirmed"):
            raise HostError(f"'{e.title}' isn't saved for {sitematch.site_of(url) or 'this page'}.", "needs_confirm")
        code = None
        if totp.is_valid(e.totp):
            code = totp.current_code(e.totp)[0]
        return {"username": e.login_name, "password": e.password, "totp": code, "site": sitematch.site_of(url)}

    def _do_copy(self, m) -> dict:
        e = self._entry(m)
        what = str(m.get("field", ""))
        values = {"username": e.login_name, "email": e.email, "password": e.password}
        if what == "totp":
            try:
                value = totp.current_code(e.totp)[0]
            except totp.TotpError as exc:
                raise HostError(f"Can't make a 2FA code: {exc}") from None
        elif what.startswith("field:"):
            index = what[6:]
            fields = e.custom_fields
            if not index.isdigit() or int(index) >= len(fields):
                raise HostError("Unknown field.")
            value = fields[int(index)].value
        elif what in values:
            value = values[what]
        else:
            raise HostError("Unknown field.")
        if not value:
            raise HostError("That field is empty.")
        return self._copy_secret(value)

    def _do_copy_text(self, m) -> dict:
        """Copy a generated password (it isn't in the vault yet), the same safe way as vault items."""
        text = str(m.get("text", ""))
        if not text or len(text) > 1000:
            raise HostError("Nothing to copy.")
        return self._copy_secret(text)

    def _copy_secret(self, value: str) -> dict:
        seconds = int(self._vault().settings.get("clipboard_clear_seconds", 20) or 0)
        if self.clipboard is None:
            raise HostError("The clipboard isn't available.")
        try:
            self.clipboard.copy(value, seconds)
        except OSError as exc:
            raise HostError(f"Couldn't copy: {exc}") from None
        return {"seconds": seconds}

    def _do_totp(self, m) -> dict:
        e = self._entry(m)
        try:
            code, remaining, period = totp.current_code(e.totp)
        except totp.TotpError as exc:
            raise HostError(f"Can't make a 2FA code: {exc}") from None
        return {"code": code, "remaining": remaining, "period": period}

    def _do_generate(self, m) -> dict:
        options = GeneratorOptions.from_dict(m.get("options") if isinstance(m.get("options"), dict) else None)
        try:
            password = generate_password(options)
        except ValueError as exc:
            raise HostError(str(exc)) from None
        return {"password": password, "bits": round(generator_entropy_bits(options), 1),
                "options": options.to_dict()}

    def _find_login(self, url: str, username: str) -> Entry | None:
        candidates = sitematch.matching_entries(self._vault().entries, url)
        name = username.strip().lower()
        return next((e for e in candidates if e.login_name.strip().lower() == name), None)

    def _do_check_login(self, m) -> dict:
        """After a sign-in form was submitted: is this login new, changed, or already saved?"""
        url, username, password = str(m.get("url", "")), str(m.get("username", "")), str(m.get("password", ""))
        if not sitematch.site_of(url) or not password:
            return {"status": "ignore"}
        existing = self._find_login(url, username)
        if existing is None:
            return {"status": "new", "site": sitematch.site_of(url)}
        if existing.password == password:
            return {"status": "same"}
        return {"status": "changed", "item": existing.id, "title": existing.title, "site": sitematch.site_of(url)}

    def _do_save_login(self, m) -> dict:
        url, username, password = str(m.get("url", "")), str(m.get("username", "")), str(m.get("password", ""))
        site = sitematch.site_of(url)
        if not site or not password:
            raise HostError("Nothing to save.")
        vault = self._vault()
        existing = self._find_login(url, username)
        if existing is not None:
            # Change a copy: if saving fails, the item in memory still matches the file.
            changed = copy.deepcopy(existing)
            changed.set_password(password)
            vault.update_entry(changed)
            return {"item": changed.id, "updated": True}
        is_email = "@" in username and "." in username.split("@", 1)[1]  # needs a dotted domain
        entry = Entry(title=str(m.get("title") or site), username="" if is_email else username.strip(),
                      email=username.strip() if is_email else "", password=password,
                      urls=[_page_address(url)], source="Saved by the browser extension")
        vault.add_entry(entry)
        return {"item": entry.id, "updated": False}


def _page_address(url: str) -> str:
    """The address to store for a page: scheme, host and port as the page had them ("http://192.168.1.1:8080"
    for a router), without the path - and never a user:password@ part."""
    parts = urlsplit(url)
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        return f"https://{sitematch.hostname(url)}"
    return f"{parts.scheme.lower()}://{parts.netloc.rpartition('@')[2].lower()}"


# The colours the extension uses (its popup and save bar look like the app): see LPV.themeColors in common.js.
THEME_KEYS = ("bg", "surface", "field", "text", "muted", "border", "hover", "accent", "accent_text", "danger",
              "warning", "success")


def theme_colors() -> dict | None:
    """The app's current colours - its theme, custom accent and background, "Follow Windows" resolved."""
    try:
        from .gui import theme  # (imports tkinter, but opens no window)

        palette = theme.resolve_palette(theme.Appearance.from_dict(appconfig.load_section("appearance")))
    except Exception:  # never let the look get in the way of the extension working
        return None
    return {"dark": palette.dark, **{key: getattr(palette, key) for key in THEME_KEYS}}


# ------------------------------------------------------------------------ main
def is_native_host_call(argv: list[str]) -> bool:
    """Firefox runs the host as: <exe> <path to the host manifest> <extension id>;
    Chrome and Edge as: <exe> chrome-extension://<extension id>/ [--parent-window=<n>]."""
    return "--native-host" in argv or EXTENSION_ID in argv or any(
        a.lower().endswith(f"{HOST_NAME}.json") or a.lower().startswith("chrome-extension://") for a in argv)


def _binary_stdio() -> tuple[BinaryIO, BinaryIO]:
    """stdin/stdout as raw byte streams (they may be missing from sys.* in the windowed exe)."""
    if sys.platform == "win32":
        import msvcrt

        for fd in (0, 1):
            try:
                msvcrt.setmode(fd, os.O_BINARY)
            except OSError:
                pass
    stdin = os.fdopen(0, "rb", buffering=0, closefd=False)
    stdout = os.fdopen(1, "wb", buffering=0, closefd=False)
    return stdin, stdout


def run(stdin: BinaryIO | None = None, stdout: BinaryIO | None = None, session: HostSession | None = None) -> int:
    if stdin is None or stdout is None:
        stdin, stdout = _binary_stdio()
    clipboard = None
    if session is None:
        clipboard = HostClipboard()
        session = HostSession(clipboard=clipboard)
    stop = threading.Event()

    def watchdog():
        while not stop.wait(15):
            session.check_idle()

    threading.Thread(target=watchdog, name="auto-lock", daemon=True).start()
    try:
        while True:
            try:
                message = read_message(stdin)
            except (HostError, ValueError, UnicodeDecodeError):
                return 1  # garbled stream: Firefox will reconnect
            if message is None:
                return 0
            write_message(stdout, session.handle(message))
    except (BrokenPipeError, OSError):
        return 0
    finally:
        stop.set()
        session.close()
        if clipboard is not None:
            clipboard.stop()
