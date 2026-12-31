"""Main window: unlock/create screen, item list, details pane, menus, auto-lock."""

from __future__ import annotations

import copy
import os
import re
import sys
import threading
import time
import tkinter as tk
import traceback
import webbrowser
from contextlib import contextmanager
from pathlib import Path
from tkinter import colorchooser, filedialog, messagebox, ttk
from tkinter import font as tkfont

from .. import APP_NAME, __version__, appconfig, cracktime, crypto, entropy, exporters, importers, pinlock, totp
from ..clipboard import SecureClipboard
from ..crypto import VaultCryptoError, VaultFormatError, WrongPasswordError
from ..models import ITEM_TYPE_LABELS, Entry
from ..storage import Vault, VaultKeyChangedError
from . import theme
from .dialogs import (ENCRYPTED_EXPORTS, AppearanceDialog, BrowserExtensionDialog, ChangeMasterDialog,
                      CrackTimeDialog, EntryDialog, ExportDialog, ExportPassphraseDialog, GeneratorDialog,
                      ImportPreviewDialog, PasswordCheckerDialog, PasswordHistoryDialog, SecretPrompt,
                      SecurityReportWindow, SettingsDialog, master_password_problem)
from .menus import Menu, MenuBar
from .widgets import MASK, PasswordField, ReadOnlyText, StrengthMeter, fmt_time

ALL_FOLDERS = "All folders"
ICON_PATH = Path(__file__).resolve().parent / "assets" / "vault.ico"
ICON_PNG_PATH = ICON_PATH.with_suffix(".png")  # Linux: Tk can't use .ico files there
IMPORT_FILETYPES = [
    ("Password exports & archives", "*.zip *.json *.csv *.pgp *.gpg *.tar *.tgz *.gz *.bz2 *.xz *.txt"),
    ("Encrypted .json (for Bitwarden)", "*.json"),
    ("PGP .zip (for Proton Pass)", "*.zip *.pgp"),
    ("Proton Pass export", "*.zip *.pgp *.json *.csv"),
    ("Bitwarden export", "*.json *.csv"),
    ("Archives", "*.zip *.tar *.tgz *.gz *.bz2 *.xz"),
    ("All files", "*.*"),
]


class VaultApp:
    """Owns the root window, the unlocked vault (if any) and app-wide services."""

    def __init__(self, root: tk.Tk, vault_path: Path):
        self.root = root
        self.vault_path = Path(vault_path)
        self.vault: Vault | None = None
        self.clipboard = SecureClipboard(root)
        self._last_activity = time.monotonic()
        self._native_dialogs = 0
        self._ticks = 0
        self._frame: ttk.Frame | None = None
        self.start_zoomed = False
        #: Quick unlock: the vault key encrypted with the PIN, in memory only (see pinlock.py).
        self.pin_lock: pinlock.PinLock | None = None
        self._pin_notice = ""

        root.title(APP_NAME)
        root.geometry("1180x700")
        root.minsize(900, 540)
        self._icon = None
        try:
            if sys.platform == "win32" and ICON_PATH.is_file():
                root.iconbitmap(default=str(ICON_PATH))  # also used by every dialog
            elif sys.platform != "win32" and ICON_PNG_PATH.is_file():
                self._icon = tk.PhotoImage(master=root, file=str(ICON_PNG_PATH))
                root.iconphoto(True, self._icon)  # True: every dialog too
        except tk.TclError:
            pass
        self.appearance = theme.Appearance.from_dict(appconfig.load_section("appearance"))
        theme.apply(root, self.appearance)
        cracktime.set_custom_hardware(appconfig.load_config().get("custom_hardware"))
        self._restore_window()
        for sequence in ("<Any-KeyPress>", "<Any-ButtonPress>", "<Motion>", "<MouseWheel>"):
            root.bind_all(sequence, self._touch, add="+")
        for sequence in ("<Control-plus>", "<Control-equal>", "<Control-KP_Add>"):
            root.bind(sequence, lambda _e: self.zoom(+1))
        for sequence in ("<Control-minus>", "<Control-KP_Subtract>"):
            root.bind(sequence, lambda _e: self.zoom(-1))
        root.bind("<Control-0>", lambda _e: self.zoom(0))
        root.bind("<Control-p>", lambda _e: self.open_checker())  # works locked or unlocked
        root.bind("<Unmap>", self._on_unmap, add="+")
        root.protocol("WM_DELETE_WINDOW", self.quit)
        root.report_callback_exception = self._report_exception
        self.show_unlock()
        root.after(1000, self._tick)

    # ----------------------------------------------------------- appearance
    def apply_appearance(self, appearance: theme.Appearance, persist: bool = True) -> None:
        self.appearance = appearance.copy()
        theme.apply(self.root, self.appearance)
        if persist:
            appconfig.update_config(appearance=self.appearance.to_dict())

    def set_theme(self, key: str) -> None:
        new = self.appearance.copy()
        new.theme = key
        self.apply_appearance(new)

    def zoom(self, step: int) -> None:
        """Ctrl +/-/0: make all text bigger, smaller, or the default size."""
        new = self.appearance.copy()
        if step == 0:
            new.ui_size, new.mono_size = theme.DEFAULT_UI_SIZE, theme.DEFAULT_MONO_SIZE
        else:
            new.ui_size = min(max(new.ui_size + step, theme.MIN_FONT_SIZE), theme.MAX_FONT_SIZE)
            new.mono_size = min(max(new.mono_size + step, theme.MIN_FONT_SIZE), theme.MAX_FONT_SIZE)
        if new != self.appearance:
            self.apply_appearance(new)

    def open_appearance(self) -> None:
        AppearanceDialog(self.root, self).show()

    def open_checker(self, initial: str = "") -> None:
        """The standalone password checker - needs no vault, stores nothing."""
        PasswordCheckerDialog(self.root, self, initial).show()

    def _restore_window(self) -> None:
        saved = appconfig.load_section("window")
        match = re.fullmatch(r"(\d+)x(\d+)\+(-?\d+)\+(-?\d+)", str(saved.get("geometry", "")))
        if match and self._fits_on_screen(*(int(g) for g in match.groups())):
            self.root.geometry(match.group(0))
        self.start_zoomed = saved.get("zoomed") is True

    def _fits_on_screen(self, width: int, height: int, x: int, y: int) -> bool:
        """Don't restore a position on a monitor that is no longer connected."""
        try:
            import ctypes

            metrics = ctypes.windll.user32.GetSystemMetrics
            left, top, total_w, total_h = metrics(76), metrics(77), metrics(78), metrics(79)
        except (AttributeError, OSError):
            left, top = 0, 0
            total_w, total_h = self.root.winfo_screenwidth(), self.root.winfo_screenheight()
        return (width >= 600 and height >= 400 and left - width // 2 <= x <= left + total_w - 120
                and top <= y <= top + total_h - 120)

    def _save_window(self) -> None:
        try:
            zoomed = is_zoomed(self.root)
            data = appconfig.load_section("window")
            if not zoomed:
                data["geometry"] = self.root.wm_geometry()
            data["zoomed"] = zoomed
            appconfig.update_config(window=data)
        except tk.TclError:
            pass

    # ----------------------------------------------------------------- state
    @property
    def unlocked(self) -> bool:
        return self.vault is not None and not self.vault.is_locked

    def _set_frame(self, frame: ttk.Frame) -> None:
        if self._frame is not None:
            self._frame.destroy()
        self._frame = frame
        frame.pack(fill="both", expand=True)

    def show_unlock(self, message: str = "", master: bool = False) -> None:
        """The unlock screen: PIN if PIN unlock is ready for this vault (unless ``master``), else master password."""
        self.root.title(APP_NAME)
        if not master and self.pin_lock is not None and self.pin_lock.matches(self.vault_path):
            self._set_frame(PinUnlockFrame(self.root, self, message))
        else:
            self._set_frame(UnlockFrame(self.root, self, message))

    def on_unlocked(self, vault: Vault, arm_pin: bool = True) -> None:
        self.vault = vault
        self.vault_path = vault.path
        appconfig.remember_vault(vault.path)
        if arm_pin:
            self._arm_pin(vault)
        self._touch()
        self.root.title(f"{APP_NAME} - {vault.path.name}")
        self._set_frame(MainFrame(self.root, self))
        if self._pin_notice:
            self._frame.flash(self._pin_notice, 15)
            self._pin_notice = ""

    # ------------------------------------------------------------- PIN unlock
    @property
    def pin_enabled(self) -> bool:
        return self.unlocked and pinlock.load_sealed(self.vault.path) is not None

    def _arm_pin(self, vault: Vault) -> None:
        """After a master-password unlock, get PIN unlock ready again if it is turned on for this vault."""
        self.forget_pin_session()
        sealed = pinlock.load_sealed(vault.path)
        if sealed is None:
            return
        key = vault.key_copy()
        try:
            pin = pinlock.unseal_pin(sealed, key)
            if pin is None:  # sealed with an older key: the master password was changed elsewhere
                pinlock.forget(vault.path)
                self._pin_notice = ("PIN unlock was turned off because the master password changed. "
                                    "Set the PIN again under File > Security settings.")
                return
            self.pin_lock = pinlock.PinLock.create(pin, key, vault.path)
        finally:
            crypto.wipe(key)

    def set_pin(self, pin: str) -> None:
        key = self.vault.key_copy()
        try:
            pinlock.save_sealed(self.vault.path, pinlock.seal_pin(pin, key))
            self.forget_pin_session()
            self.pin_lock = pinlock.PinLock.create(pin, key, self.vault.path)
        finally:
            crypto.wipe(key)

    def disable_pin(self) -> None:
        if self.vault is not None:
            pinlock.forget(self.vault.path)
        self.forget_pin_session()

    def forget_pin_session(self) -> None:
        if self.pin_lock is not None:
            self.pin_lock.wipe()
            self.pin_lock = None

    def lock(self, message: str = "Vault locked.") -> None:
        if self.vault is None:
            return
        for child in list(self.root.winfo_children()):
            if isinstance(child, tk.Toplevel):
                child.destroy()
        self.clipboard.clear_if_ours()
        self.vault.lock()
        self.vault = None
        entropy.clear_cache()
        self.show_unlock(message)

    def quit(self) -> None:
        self._save_window()
        self.forget_pin_session()
        self.clipboard.clear_if_ours()
        if self.vault is not None:
            self.vault.lock()
            self.vault = None
        entropy.clear_cache()
        self.root.destroy()

    # ------------------------------------------------------------- auto-lock
    def _touch(self, _event=None) -> None:
        self._last_activity = time.monotonic()

    def _on_unmap(self, event) -> None:
        if event.widget is not self.root or not self.unlocked:
            return
        if self.vault.settings.get("lock_on_minimize") and self.root.state() == "iconic":
            self.root.after_idle(lambda: self.lock("Locked because the window was minimized."))

    def _tick(self) -> None:
        try:
            self._ticks += 1
            if self.unlocked and self._native_dialogs == 0:
                minutes = int(self.vault.settings.get("auto_lock_minutes", 5) or 0)
                if minutes and time.monotonic() - self._last_activity > minutes * 60:
                    self.lock(f"Locked automatically after {minutes} minute(s) of inactivity.")
            if self.unlocked and self._ticks % 2 == 0 and self._native_dialogs == 0:
                self._pick_up_outside_changes()
            # "Follow Windows" / "Follow system": pick up light/dark changes made in the system's settings.
            if self._ticks % 3 == 0 and self.appearance.theme == "system":
                if theme.system_prefers_dark() != theme.palette().dark:
                    theme.apply(self.root, self.appearance)
        finally:
            self.root.after(1000, self._tick)

    def _pick_up_outside_changes(self) -> None:
        """Show logins saved meanwhile by the Firefox extension (or another copy of the app)."""
        try:
            changed = self.vault.reload_if_changed(keep_settings=False)
        except WrongPasswordError:
            self.lock("The vault file now has a different master password (changed elsewhere). Unlock it again.")
            return
        except VaultFormatError as exc:  # e.g. replaced by a file from a newer version - never save over it
            self.lock(f"The vault file was changed outside this app and can't be read: {exc}.")
            return
        except (OSError, VaultCryptoError):
            return
        if changed and isinstance(self._frame, MainFrame):
            self._frame.refresh()
            self._frame.flash("The vault was updated outside this window (for example by the browser extension).")

    # ---------------------------------------------------------- app services
    def copy_secret(self, text: str) -> int:
        seconds = int(self.vault.settings.get("clipboard_clear_seconds", 20)) if self.unlocked else 20
        self.clipboard.copy(text, seconds)
        return seconds

    @contextmanager
    def _native(self):
        """Native dialogs block Tk; pause the auto-lock while one is open."""
        self._native_dialogs += 1
        try:
            yield
        finally:
            self._native_dialogs -= 1
            self._touch()

    def info(self, title: str, message: str, parent=None) -> None:
        with self._native():
            messagebox.showinfo(title, message, parent=parent or self.root)

    def error(self, title: str, message: str, parent=None) -> None:
        with self._native():
            messagebox.showerror(title, message, parent=parent or self.root)

    def confirm(self, title: str, message: str, parent=None, warning: bool = False) -> bool:
        with self._native():
            return messagebox.askyesno(title, message, parent=parent or self.root,
                                       icon=messagebox.WARNING if warning else messagebox.QUESTION)

    def ask_secret(self, title: str, prompt: str, parent=None) -> str | None:
        return SecretPrompt(parent or self.root, title, prompt).show()

    def ask_color(self, initial: str, parent=None, title: str = "Accent colour") -> str | None:
        with self._native():
            _rgb, color = colorchooser.askcolor(initial, parent=parent or self.root, title=title)
        return color

    def save_custom_hardware(self) -> None:
        appconfig.update_config(custom_hardware=cracktime.custom_hardware_config())

    def ask_open_file(self, **kwargs) -> str:
        with self._native():
            return filedialog.askopenfilename(parent=self.root, **kwargs)

    def ask_save_file(self, **kwargs) -> str:
        with self._native():
            return filedialog.asksaveasfilename(parent=self.root, **kwargs)

    def _report_exception(self, exc_type, value, tb) -> None:
        if isinstance(value, tk.TclError) and not self.unlocked:
            return  # a widget was destroyed by auto-lock while a callback was pending
        traceback.print_exception(exc_type, value, tb)
        messagebox.showerror(APP_NAME, f"Unexpected error:\n{exc_type.__name__}: {value}", parent=self.root)


# ============================================================== unlock screen
class UnlockFrame(ttk.Frame):
    def __init__(self, master, app: VaultApp, message: str = ""):
        super().__init__(master, padding=24)
        self.app = app
        self.path = app.vault_path
        self._failures = 0
        self._busy = False

        card = ttk.Frame(self, padding=30)
        card.place(relx=0.5, rely=0.45, anchor="center")
        ttk.Label(card, text=APP_NAME, style="Heading.TLabel").grid(row=0, column=0, columnspan=2, sticky="w")
        ttk.Label(card, text="Your passwords stay on this PC, encrypted with AES-256-GCM. The key is derived "
                             "from your master password with Argon2id.", style="Muted.TLabel",
                  wraplength=470, justify="left").grid(row=1, column=0, columnspan=2, sticky="w", pady=(4, 14))

        where = ttk.Frame(card)
        where.grid(row=2, column=0, columnspan=2, sticky="ew", pady=(0, 12))
        ttk.Label(where, text=f"Vault file: {self.path}", style="Muted.TLabel", wraplength=470,
                  justify="left").pack(anchor="w")
        links = ttk.Frame(where)
        links.pack(anchor="w", pady=(4, 0))
        ttk.Button(links, text="Open another vault...", command=self._open_other).pack(side="left")
        ttk.Button(links, text="New vault file...", command=self._new_other).pack(side="left", padx=6)

        self.form = ttk.Frame(card)
        self.form.grid(row=3, column=0, columnspan=2, sticky="ew")
        self.form.columnconfigure(1, weight=1)
        self.status = ttk.Label(card, text=message, style="Muted.TLabel", wraplength=470, justify="left")
        self.status.grid(row=4, column=0, columnspan=2, sticky="w", pady=(12, 0))

        # The password checker works without a vault, so it lives on the launch screen too.
        checker = ttk.Frame(card)
        checker.grid(row=5, column=0, columnspan=2, sticky="ew", pady=(18, 0))
        ttk.Separator(checker).pack(fill="x", pady=(0, 12))
        row = ttk.Frame(checker)
        row.pack(fill="x")
        about = ttk.Frame(row)
        about.pack(side="left", fill="x", expand=True)
        ttk.Label(about, text="Password checker", style="Bold.TLabel").pack(anchor="w")
        ttk.Label(about, text="Test any password's strength, entropy and brute-force time. No vault needed, "
                              "nothing is saved.", style="Muted.TLabel", wraplength=300, justify="left").pack(anchor="w")
        ttk.Button(row, text="Open password checker", command=app.open_checker).pack(side="right", padx=(12, 0))

        footer = ttk.Frame(card)
        footer.grid(row=6, column=0, columnspan=2, sticky="ew", pady=(16, 0))
        ttk.Button(footer, text="Appearance...", command=app.open_appearance).pack(side="left")
        ttk.Label(footer, text=f"v{__version__}", style="Muted.TLabel").pack(side="right")

        if self.path.exists():
            self._build_unlock()
        else:
            self._build_create()

    def _set_status(self, text: str, error: bool = False) -> None:
        self.status.configure(text=text, style="Danger.TLabel" if error else "Muted.TLabel")

    # --------------------------------------------------------------- unlock
    def _build_unlock(self) -> None:
        self.pw_var = tk.StringVar()
        ttk.Label(self.form, text="Master password").grid(row=0, column=0, sticky="w", padx=(0, 10))
        self.pw_field = PasswordField(self.form, self.pw_var, width=34)
        self.pw_field.grid(row=0, column=1, sticky="ew")
        self.action_btn = ttk.Button(self.form, text="Unlock", style="Accent.TButton", command=self._unlock)
        self.action_btn.grid(row=1, column=1, sticky="e", pady=(10, 0))
        self.pw_field.entry.bind("<Return>", lambda _e: self._unlock())
        self.after(50, self.pw_field.focus)

    def _unlock(self) -> None:
        password = self.pw_var.get()
        if self._busy or not password:
            if not password:
                self._set_status("Enter your master password.", error=True)
            return
        self._run_in_thread("Unlocking...", lambda: Vault.unlock(self.path, password), self._unlock_done)

    def _unlock_done(self, vault: Vault | None, error: BaseException | None) -> None:
        if vault is not None:
            self.pw_var.set("")
            self.app.on_unlocked(vault)
            return
        if isinstance(error, WrongPasswordError):
            self._failures += 1
            delay = 0 if self._failures < 3 else min(2 ** (self._failures - 2), 30)
            message = "Incorrect master password."
            if delay:
                message += f" Please wait {delay} seconds before trying again."
                self.action_btn.state(["disabled"])
                self.after(delay * 1000, lambda: self.action_btn.state(["!disabled"]))
            self._set_status(message, error=True)
            self.pw_field.entry.select_range(0, "end")
            self.pw_field.focus()
        else:
            self._set_status(f"Could not open the vault: {error}", error=True)

    # --------------------------------------------------------------- create
    def _build_create(self) -> None:
        self.pw_var = tk.StringVar()
        self.confirm_var = tk.StringVar()
        ttk.Label(self.form, text="No vault exists here yet. Choose a master password to create one.\n"
                                  "It can't be recovered if you forget it - write it down somewhere safe.",
                  wraplength=470, justify="left").grid(row=0, column=0, columnspan=2, sticky="w", pady=(0, 10))
        ttk.Label(self.form, text="Master password").grid(row=1, column=0, sticky="w", padx=(0, 10), pady=4)
        self.pw_field = PasswordField(self.form, self.pw_var, width=34)
        self.pw_field.grid(row=1, column=1, sticky="ew", pady=4)
        ttk.Label(self.form, text="Confirm").grid(row=2, column=0, sticky="w", padx=(0, 10), pady=4)
        confirm = PasswordField(self.form, self.confirm_var, width=34)
        confirm.grid(row=2, column=1, sticky="ew", pady=4)
        meter = StrengthMeter(self.form, width=150)
        meter.grid(row=3, column=1, sticky="w")
        self.pw_var.trace_add("write", lambda *_: meter.show_password(self.pw_var.get()))
        ttk.Button(self.form, text="Check in detail...", style="Small.TButton",
                   command=lambda: self.app.open_checker(self.pw_var.get())).grid(row=4, column=1, sticky="w",
                                                                                  pady=(10, 0))
        self.action_btn = ttk.Button(self.form, text="Create vault", style="Accent.TButton", command=self._create)
        self.action_btn.grid(row=4, column=1, sticky="e", pady=(10, 0))
        confirm.entry.bind("<Return>", lambda _e: self._create())
        self.after(50, self.pw_field.focus)

    def _create(self) -> None:
        if self._busy:
            return
        password = self.pw_var.get()
        problem = master_password_problem(password, self.confirm_var.get())
        if problem:
            self._set_status(problem, error=True)
            return
        self._run_in_thread("Creating vault...", lambda: Vault.create(self.path, password), self._create_done)

    def _create_done(self, vault: Vault | None, error: BaseException | None) -> None:
        if vault is not None:
            self.pw_var.set("")
            self.confirm_var.set("")
            self.app.on_unlocked(vault)
        else:
            self._set_status(f"Could not create the vault: {error}", error=True)

    # -------------------------------------------------------------- helpers
    def _run_in_thread(self, status: str, work, done) -> None:
        """Run the (slow, Argon2id) key derivation off the UI thread."""
        self._busy = True
        self.action_btn.state(["disabled"])
        self._set_status(status)
        self.configure(cursor="watch")
        box: dict = {}

        def target():
            try:
                box["value"] = work()
            except Exception as exc:  # reported in the UI
                box["error"] = exc

        thread = threading.Thread(target=target, daemon=True)
        thread.start()

        def poll():
            if thread.is_alive():
                self.after(40, poll)
                return
            self._busy = False
            self.configure(cursor="")
            self.action_btn.state(["!disabled"])
            done(box.get("value"), box.get("error"))

        poll()

    def _open_other(self) -> None:
        path = self.app.ask_open_file(title="Open vault", filetypes=[("Vault files", "*.lpv"), ("All files", "*.*")])
        if path:
            self.app.forget_pin_session()
            self.app.vault_path = Path(path)
            self.app.show_unlock()

    def _new_other(self) -> None:
        path = self.app.ask_save_file(title="Create a new vault file", defaultextension=".lpv",
                                      initialfile="vault.lpv", filetypes=[("Vault files", "*.lpv")])
        if not path:
            return
        if Path(path).exists():
            self.app.error("File exists", "That file already exists. Choose 'Open another vault' to unlock it, "
                                          "or pick a new file name.")
            return
        self.app.forget_pin_session()
        self.app.vault_path = Path(path)
        self.app.show_unlock()


class PinUnlockFrame(ttk.Frame):
    """Quick unlock after an auto-lock: the PIN decrypts the vault key kept in memory."""

    def __init__(self, master, app: VaultApp, message: str = ""):
        super().__init__(master, padding=24)
        self.app = app
        card = ttk.Frame(self, padding=30)
        card.place(relx=0.5, rely=0.42, anchor="center")
        ttk.Label(card, text="Vault locked", style="Heading.TLabel").grid(row=0, column=0, columnspan=3, sticky="w")
        ttk.Label(card, text=f"Enter your PIN to unlock {app.vault_path.name}.", style="Muted.TLabel",
                  wraplength=420, justify="left").grid(row=1, column=0, columnspan=3, sticky="w", pady=(4, 16))
        ttk.Label(card, text="PIN").grid(row=2, column=0, sticky="w", padx=(0, 10))
        self.pin_var = tk.StringVar()
        digits_only = (self.register(lambda s: s == "" or (s.isascii() and s.isdigit() and len(s) <= pinlock.MAX_DIGITS)),
                       "%P")
        self.entry = ttk.Entry(card, textvariable=self.pin_var, show="•", width=10, font="LPVMonoLarge",
                               validate="key", validatecommand=digits_only)
        self.entry.grid(row=2, column=1, sticky="w")
        self.button = ttk.Button(card, text="Unlock", style="Accent.TButton", command=self._unlock)
        self.button.grid(row=2, column=2, sticky="w", padx=(10, 0))
        self.status = ttk.Label(card, text=message, style="Muted.TLabel", wraplength=420, justify="left")
        self.status.grid(row=3, column=0, columnspan=3, sticky="w", pady=(12, 0))
        ttk.Button(card, text="Use master password instead", style="Small.TButton",
                   command=lambda: app.show_unlock(master=True)).grid(row=4, column=0, columnspan=3, sticky="w",
                                                                      pady=(16, 0))
        self.entry.bind("<Return>", lambda _e: self._unlock())
        self.after(50, self.entry.focus_set)

    def _unlock(self) -> None:
        pin = self.pin_var.get()
        if not pin or self.app.pin_lock is None:
            return
        try:
            key = self.app.pin_lock.open(pin)
        except pinlock.WrongPinError as exc:
            self.status.configure(text=str(exc), style="Danger.TLabel")
            self.entry.select_range(0, "end")
            return
        except pinlock.PinLockedOutError as exc:
            self.app.forget_pin_session()
            self.app.show_unlock(str(exc), master=True)
            return
        finally:
            self.pin_var.set("")
        try:
            vault = Vault.unlock_with_key(self.app.vault_path, key)
        except WrongPasswordError:
            self.app.forget_pin_session()
            self.app.show_unlock("The vault file has changed since it was unlocked (for example its master password "
                                 "was changed on another device). Enter the master password.", master=True)
            return
        except (OSError, VaultCryptoError) as exc:
            self.status.configure(text=f"Could not open the vault: {exc}", style="Danger.TLabel")
            return
        finally:
            crypto.wipe(key)
        self.app.on_unlocked(vault, arm_pin=False)


# ================================================================ main window
class MainFrame(ttk.Frame):
    COLUMNS = (("title", "Title", 200), ("username", "Username / email", 190), ("folder", "Folder", 120),
               ("strength", "Strength", 130), ("modified", "Modified", 85))

    def __init__(self, master, app: VaultApp):
        super().__init__(master)
        self.app = app
        self.search_var = tk.StringVar()
        self.folder_var = tk.StringVar(value=ALL_FOLDERS)
        self.theme_var = tk.StringVar(value=app.appearance.theme)
        self.sort_column = "title"
        self.sort_reverse = False
        self.selected_id: str | None = None
        self.report_window: SecurityReportWindow | None = None
        self._status_job = None

        self._build_menu()
        self._build_toolbar()
        self._build_body()
        self._build_statusbar()
        self.search_var.trace_add("write", lambda *_: self.refresh())
        self._bind_keys()
        self._apply_columns()
        self.refresh()
        self.search_entry.focus_set()

    @property
    def vault(self) -> Vault:
        return self.app.vault

    def on_theme_change(self) -> None:
        """Called by the theme engine after the appearance changes."""
        self.theme_var.set(self.app.appearance.theme)
        self._apply_columns()
        self.refresh()

    # ------------------------------------------------------------------ build
    def _build_menu(self) -> None:
        bar = MenuBar(self)
        bar.pack(fill="x")
        self.menubar = bar

        file_menu = bar.add("File")
        file_menu.add_command(label="Import passwords / archive...", command=self.import_data, accelerator="Ctrl+I")
        file_menu.add_command(label="Export / backup...", command=self.export_data, accelerator="Ctrl+E")
        file_menu.add_separator()
        file_menu.add_command(label="Security settings...", command=self.settings)
        file_menu.add_command(label="Change master password...", command=self.change_master)
        file_menu.add_separator()
        file_menu.add_command(label="Lock", command=lambda: self.app.lock(), accelerator="Ctrl+L")
        file_menu.add_command(label="Exit", command=self.app.quit)

        item_menu = bar.add("Item")
        item_menu.add_command(label="New item...", command=self.new_entry, accelerator="Ctrl+N")
        item_menu.add_command(label="Edit item...", command=self.edit_entry, accelerator="Enter")
        item_menu.add_command(label="Delete item", command=self.delete_entry, accelerator="Del")
        item_menu.add_separator()
        item_menu.add_command(label="Copy username", command=self.copy_username, accelerator="Ctrl+B")
        item_menu.add_command(label="Copy password", command=self.copy_password, accelerator="Ctrl+C")
        item_menu.add_command(label="Copy 2FA code", command=self.copy_totp, accelerator="Ctrl+O")
        item_menu.add_command(label="Open website", command=self.open_url)
        item_menu.add_separator()
        item_menu.add_command(label="Estimate brute-force time...", command=self.crack_estimate,
                              accelerator="Ctrl+T")

        view = bar.add("View")
        themes = bar.submenu(view)
        for key, label in theme.THEME_CHOICES.items():
            themes.add_radiobutton(label=label, value=key, variable=self.theme_var,
                                   command=lambda k=key: self.app.set_theme(k))
        view.add_cascade(label="Theme", menu=themes)
        view.add_command(label="Appearance...", command=self.app.open_appearance, accelerator="Ctrl+,")
        view.add_separator()
        view.add_command(label="Larger text", command=lambda: self.app.zoom(+1), accelerator="Ctrl++")
        view.add_command(label="Smaller text", command=lambda: self.app.zoom(-1), accelerator="Ctrl+-")
        view.add_command(label="Default text size", command=lambda: self.app.zoom(0), accelerator="Ctrl+0")

        tools = bar.add("Tools")
        tools.add_command(label="Password generator...", command=self.generator, accelerator="Ctrl+G")
        tools.add_command(label="Password checker...", command=self.app.open_checker, accelerator="Ctrl+P")
        tools.add_command(label="Password security report...", command=self.security_report, accelerator="Ctrl+R")
        tools.add_separator()
        tools.add_command(label="Firefox extension...",
                          command=lambda: BrowserExtensionDialog(self, self.app, "firefox").show())
        tools.add_command(label="Chrome / Edge / Opera extension...",
                          command=lambda: BrowserExtensionDialog(self, self.app, "chromium").show())

        self.context_menu = Menu(self)
        self.context_menu.add_command(label="Copy username", command=self.copy_username)
        self.context_menu.add_command(label="Copy password", command=self.copy_password)
        self.context_menu.add_command(label="Copy 2FA code", command=self.copy_totp)
        self.context_menu.add_command(label="Open website", command=self.open_url)
        self.context_menu.add_command(label="Estimate brute-force time...", command=self.crack_estimate)
        self.context_menu.add_separator()
        self.context_menu.add_command(label="Edit...", command=self.edit_entry)
        self.context_menu.add_command(label="Delete", command=self.delete_entry)

    def _build_toolbar(self) -> None:
        bar = ttk.Frame(self, padding=(10, 8, 10, 4))
        bar.pack(fill="x")
        groups = [
            [("New", self.new_entry), ("Edit", self.edit_entry), ("Delete", self.delete_entry)],
            [("Copy username", self.copy_username), ("Copy password", self.copy_password),
             ("Copy 2FA code", self.copy_totp)],
            [("Generator", self.generator), ("Check password", self.app.open_checker),
             ("Import", self.import_data), ("Security report", self.security_report)],
        ]
        for i, group in enumerate(groups):
            if i:
                ttk.Separator(bar, orient="vertical").pack(side="left", fill="y", padx=8, pady=2)
            for text, command in group:
                ttk.Button(bar, text=text, command=command, style="Toolbar.TButton").pack(side="left", padx=2)
        ttk.Button(bar, text="Lock", command=lambda: self.app.lock(), style="Toolbar.TButton").pack(side="right")

        search = ttk.Frame(self, padding=(10, 4, 10, 6))
        search.pack(fill="x")
        ttk.Label(search, text="Search").pack(side="left")
        self.search_entry = ttk.Entry(search, textvariable=self.search_var, width=40)
        self.search_entry.pack(side="left", padx=(6, 16))
        ttk.Label(search, text="Folder").pack(side="left")
        self.folder_combo = ttk.Combobox(search, textvariable=self.folder_var, state="readonly", width=28)
        self.folder_combo.pack(side="left", padx=6)
        self.folder_combo.bind("<<ComboboxSelected>>", lambda _e: self.refresh())

    def _build_body(self) -> None:
        paned = ttk.PanedWindow(self, orient="horizontal")
        paned.pack(fill="both", expand=True, padx=10)

        left = ttk.Frame(paned)
        left.columnconfigure(0, weight=1)
        left.rowconfigure(0, weight=1)
        self.tree = ttk.Treeview(left, columns=[c[0] for c in self.COLUMNS], show="headings", selectmode="browse")
        for key, text, width in self.COLUMNS:
            self.tree.heading(key, text=text, command=lambda k=key: self._sort(k))
            self.tree.column(key, width=width, anchor="w", stretch=key in ("title", "username"))
        scroll = ttk.Scrollbar(left, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        scroll.grid(row=0, column=1, sticky="ns")
        self.tree.bind("<<TreeviewSelect>>", self._on_select)
        self.tree.bind("<Double-1>", lambda _e: self.edit_entry())
        self.tree.bind("<Return>", lambda _e: self.edit_entry())
        self.tree.bind("<Button-3>", self._show_context_menu)
        paned.add(left, weight=3)

        self.details = ttk.Frame(paned, padding=(16, 4, 6, 4))
        paned.add(self.details, weight=2)
        self.paned = paned
        paned.bind("<Map>", self._initial_split, add="+")

    def _initial_split(self, _event=None) -> None:
        """Start with ~60% for the list and ~40% for the details pane."""
        self.paned.unbind("<Map>")
        self.after_idle(lambda: self.paned.sashpos(0, max(420, int(self.paned.winfo_width() * 0.6))))

    def _build_statusbar(self) -> None:
        bar = ttk.Frame(self, padding=(10, 4))
        bar.pack(fill="x", side="bottom")
        self.status = ttk.Label(bar, text="", style="Muted.TLabel")
        self.status.pack(side="left")
        self.status_right = ttk.Label(bar, text="", style="Muted.TLabel")
        self.status_right.pack(side="right")

    def _bind_keys(self) -> None:
        root = self.app.root
        bindings = {
            "<Control-n>": self.new_entry, "<Control-i>": self.import_data, "<Control-g>": self.generator,
            "<Control-r>": self.security_report, "<Control-l>": lambda: self.app.lock(),
            "<Control-b>": self.copy_username, "<Control-f>": self.search_entry.focus_set,
            "<Control-comma>": self.app.open_appearance, "<Control-t>": self.crack_estimate,
            "<Control-o>": self.copy_totp, "<Control-e>": self.export_data,
        }
        for sequence, command in bindings.items():
            self.tree.bind(sequence, lambda _e, c=command: (c(), "break")[1])
            self.search_entry.bind(sequence, lambda _e, c=command: (c(), "break")[1])
        self.tree.bind("<Control-c>", lambda _e: self.copy_password())
        self.tree.bind("<Delete>", lambda _e: self.delete_entry())
        self.search_entry.bind("<Down>", lambda _e: self._focus_tree())
        # Window-level shortcuts that don't clash with text editing.
        for sequence in ("<Control-n>", "<Control-g>", "<Control-r>", "<Control-l>", "<Control-i>", "<Control-comma>",
                         "<Control-t>", "<Control-o>", "<Control-e>"):
            root.bind(sequence, lambda _e, c=bindings[sequence]: c() if self.app.unlocked and
                      self.winfo_exists() else None)
        # Alt+F / Alt+I / Alt+V / Alt+T open the menus.
        for label in ("File", "Item", "View", "Tools"):
            root.bind(f"<Alt-{label[0].lower()}>", lambda _e, l=label: self._open_menu(l))

    def _open_menu(self, label: str) -> str | None:
        if not (self.app.unlocked and self.winfo_exists()):
            return None
        self.menubar.post(label)
        return "break"  # Windows' own Alt-key handling would otherwise look for a native menu and beep

    def _apply_columns(self) -> None:
        shown = self.app.appearance.columns
        self.tree.configure(displaycolumns=["title", *[c for c, _t, _w in self.COLUMNS[1:] if c in shown]])
        # Size the fixed columns to their content at the current font size; Title and
        # Username stretch to fill the rest, so nothing is cut off when the text gets bigger.
        body = tkfont.nametofont("TkDefaultFont")
        heading = tkfont.nametofont("TkHeadingFont")

        def fit(title: str, sample: str) -> int:
            return max(body.measure(sample), heading.measure(title)) + 24

        widths = {"title": 150, "username": 150, "folder": fit("Folder", "Personal (Trash)"),
                  "strength": fit("Strength", "Very Strong (158)"), "modified": fit("Modified", "2026-12-04")}
        for key, width in widths.items():
            self.tree.column(key, width=width, minwidth=60)

    # ------------------------------------------------------------ list/detail
    def _report_for(self, entry: Entry) -> entropy.StrengthReport | None:
        if not entry.password:
            return None
        return entropy.analyze_password(entry.password, entropy.entry_user_inputs(entry))

    def _sort_value(self, entry: Entry):
        if self.sort_column == "strength":
            report = self._report_for(entry)
            return report.effective_bits if report else -1.0
        if self.sort_column == "modified":
            return entry.modified
        if self.sort_column == "username":
            return entry.login_name.lower()
        if self.sort_column == "folder":
            return entry.folder.lower()
        return entry.title.lower()

    def _sort(self, column: str) -> None:
        self.sort_reverse = not self.sort_reverse if self.sort_column == column else False
        self.sort_column = column
        self.refresh()

    def refresh(self, select_id: str | None = None) -> None:
        if not self.app.unlocked:
            return
        p = theme.palette()
        a = self.app.appearance
        for rating in ("Very Weak", "Weak"):
            self.tree.tag_configure(rating, foreground=theme.rating_color(rating))
        self.tree.tag_configure("odd", background=theme.mix(p.field, p.text, 0.045))

        folders = self.vault.folders()
        self.folder_combo.configure(values=[ALL_FOLDERS, *folders])
        folder = self.folder_var.get()
        if folder != ALL_FOLDERS and folder not in folders:
            folder = ALL_FOLDERS
            self.folder_var.set(folder)
        query = self.search_var.get().strip()
        entries = [e for e in self.vault.entries
                   if (folder == ALL_FOLDERS or e.folder == folder) and e.matches(query)]
        entries.sort(key=self._sort_value, reverse=self.sort_reverse)

        self.tree.delete(*self.tree.get_children())
        weak = 0
        for index, e in enumerate(entries):
            report = self._report_for(e)
            strength = f"{report.rating} ({report.effective_bits:.0f})" if report else "-"
            tags = []
            if report and report.is_weak:
                weak += 1
                if a.highlight_weak:
                    tags.append(report.rating)
            if a.striped_rows and index % 2:
                tags.append("odd")
            self.tree.insert("", "end", iid=e.id, tags=tags,
                             values=(e.title, e.login_name, e.folder, strength, fmt_time(e.modified)))
        target = select_id or self.selected_id
        if target and self.tree.exists(target):
            self.tree.selection_set(target)
            self.tree.see(target)
        else:
            self.selected_id = None
            self._show_details(None)
        total = len(self.vault.entries)
        shown = f"{len(entries)} of {total} items" if len(entries) != total else f"{total} items"
        self.status_right.configure(text=f"{shown}  |  {weak} weak shown  |  {self.vault.path}")

    def _focus_tree(self) -> None:
        children = self.tree.get_children()
        if children:
            self.tree.focus_set()
            if not self.tree.selection():
                self.tree.selection_set(children[0])
            self.tree.focus(self.tree.selection()[0])

    def _on_select(self, _event=None) -> None:
        sel = self.tree.selection()
        self.selected_id = sel[0] if sel else None
        self._show_details(self.vault.get_entry(self.selected_id) if self.selected_id else None)

    def _show_context_menu(self, event) -> None:
        row = self.tree.identify_row(event.y)
        if row:
            self.tree.selection_set(row)
            self.context_menu.popup(event.x_root, event.y_root)

    def _selected(self) -> Entry | None:
        if not self.app.unlocked or not self.selected_id:
            return None
        return self.vault.get_entry(self.selected_id)

    def _totp_row(self, d: ttk.Frame, row: int, entry: Entry) -> None:
        """Live 2FA code with a countdown, refreshed every second while the item is shown."""
        ttk.Label(d, text="2FA code", style="Muted.TLabel").grid(row=row, column=0, sticky="nw", padx=(0, 10), pady=3)
        box = ttk.Frame(d)
        box.grid(row=row, column=2, sticky="e")
        try:
            totp.parse(entry.totp)
        except totp.TotpError as exc:
            ttk.Label(d, text=f"Can't make codes: {exc}", style="Warning.TLabel", wraplength=250,
                      justify="left").grid(row=row, column=1, sticky="w", pady=3)
            ttk.Button(box, text="Copy key", style="Small.TButton",
                       command=lambda: self._copy(entry.totp, "2FA key", True)).pack(side="left", padx=1)
            return
        cell = ttk.Frame(d)
        cell.grid(row=row, column=1, sticky="w", pady=3)
        code_label = ttk.Label(cell, text="", font="LPVMonoLarge")
        code_label.pack(side="left")
        left_label = ttk.Label(cell, text="", style="Muted.TLabel")
        left_label.pack(side="left", padx=(10, 0))
        ttk.Button(box, text="Copy", style="Small.TButton", command=self.copy_totp).pack(side="left", padx=1)

        def tick() -> None:
            self._totp_job = None
            if not self.app.unlocked or not code_label.winfo_exists():
                return
            code, remaining, _period = totp.current_code(entry.totp)
            code_label.configure(text=totp.format_code(code))
            left_label.configure(text=f"{remaining} s", style="Warning.TLabel" if remaining <= 5 else "Muted.TLabel")
            # Wake just after the next whole second so the countdown stays in step with the clock.
            self._totp_job = self.after(1005 - int(time.time() * 1000) % 1000, tick)

        tick()

    def _show_details(self, entry: Entry | None) -> None:
        if getattr(self, "_totp_job", None):
            self.after_cancel(self._totp_job)
            self._totp_job = None
        for child in self.details.winfo_children():
            child.destroy()
        d = self.details
        d.columnconfigure(1, weight=1)
        if entry is None:
            text = ("Select an item to see its details." if self.vault.entries else
                    "Your vault is empty.\n\nClick 'New' to add a password, or 'Import' to bring in an export: "
                    "Proton Pass (.zip incl. PGP-encrypted, .json, .csv), Bitwarden (.json incl. encrypted, .csv), "
                    "this app's own exports, or a CSV from another password manager.")
            ttk.Label(d, text=text, style="Muted.TLabel", wraplength=360, justify="left").grid(
                row=0, column=0, sticky="nw")
            return

        ttk.Label(d, text=entry.title, style="Title.TLabel", wraplength=380).grid(
            row=0, column=0, columnspan=3, sticky="w")
        subtitle = ITEM_TYPE_LABELS.get(entry.item_type, "Item") + (f"  |  {entry.folder}" if entry.folder else "")
        ttk.Label(d, text=subtitle, style="Muted.TLabel").grid(row=1, column=0, columnspan=3, sticky="w", pady=(0, 10))
        row = 2

        def field(label: str, value: str, buttons=(), font=None) -> None:
            nonlocal row
            ttk.Label(d, text=label, style="Muted.TLabel").grid(row=row, column=0, sticky="nw", padx=(0, 10), pady=3)
            # Long unbroken values (URLs, emails) are shortened; Copy/Open still use the full value.
            shown = value if len(value) <= limit else value[:limit - 1] + "…"
            ttk.Label(d, text=shown, wraplength=250, font=font).grid(row=row, column=1, sticky="w", pady=3)
            box = ttk.Frame(d)
            box.grid(row=row, column=2, sticky="e")
            for text, command in buttons:
                ttk.Button(box, text=text, style="Small.TButton", command=command).pack(side="left", padx=1)
            row += 1

        limit = max(16, round(34 * 9 / self.app.appearance.ui_size))  # ~34 characters fit at 9 pt

        if entry.username:
            field("Username", entry.username, [("Copy", lambda: self._copy(entry.username, "Username", False))])
        if entry.email:
            field("Email", entry.email, [("Copy", lambda: self._copy(entry.email, "Email", False))])
        if entry.password:
            ttk.Label(d, text="Password", style="Muted.TLabel").grid(row=row, column=0, sticky="w", padx=(0, 10), pady=3)
            pw_label = ttk.Label(d, text=MASK * min(len(entry.password), 16), style="Mono.TLabel", wraplength=250)
            pw_label.grid(row=row, column=1, sticky="w", pady=3)
            box = ttk.Frame(d)
            box.grid(row=row, column=2, sticky="e")
            state = {"shown": False}

            def toggle():
                state["shown"] = not state["shown"]
                pw_label.configure(text=entry.password if state["shown"] else MASK * min(len(entry.password), 16))
                show_btn.configure(text="Hide" if state["shown"] else "Show")

            show_btn = ttk.Button(box, text="Show", style="Small.TButton", command=toggle)
            show_btn.pack(side="left", padx=1)
            ttk.Button(box, text="Copy", style="Small.TButton", command=self.copy_password).pack(side="left", padx=1)
            row += 1
            meter = StrengthMeter(d, width=120, detail=False)
            meter.grid(row=row, column=1, columnspan=2, sticky="w")
            report = meter.show_password(entry.password, entropy.entry_user_inputs(entry))
            row += 1
            if report:
                ttk.Label(d, text=f"{report.effective_bits:.0f} bits effective, {report.naive_bits:.0f} bits charset\n"
                                  f"Offline crack time: {report.crack_time_offline}",
                          style="Muted.TLabel", wraplength=230, justify="left").grid(
                    row=row, column=1, columnspan=2, sticky="w")
                row += 1
                ttk.Button(d, text="Brute-force time on typical hardware...", style="Small.TButton",
                           command=lambda: self.crack_estimate(entry.id)).grid(
                    row=row, column=1, columnspan=2, sticky="w", pady=(4, 2))
                row += 1
        for url in entry.urls[:5]:
            field("Website", url, [("Open", lambda u=url: self._open(u)),
                                   ("Copy", lambda u=url: self._copy(u, "Website", False))])
        if entry.totp:
            self._totp_row(d, row, entry)
            row += 1
        for cf in entry.custom_fields:
            value = MASK * 8 if cf.hidden else cf.value
            field(cf.name, value, [("Copy", lambda c=cf: self._copy(c.value, c.name, c.hidden))])
        if entry.notes.strip():
            ttk.Label(d, text="Notes", style="Muted.TLabel").grid(row=row, column=0, sticky="nw", padx=(0, 10), pady=(8, 3))
            notes = ReadOnlyText(d, height=6, width=40)
            notes.set_text(entry.notes)
            notes.grid(row=row, column=1, columnspan=2, sticky="nsew", pady=(8, 3))
            row += 1
        meta = f"Created {fmt_time(entry.created, True)}  |  Modified {fmt_time(entry.modified, True)}"
        if entry.source:
            meta += f"\nImported from {entry.source}"
        ttk.Label(d, text=meta, style="Muted.TLabel", justify="left").grid(
            row=row, column=0, columnspan=3, sticky="w", pady=(12, 0))
        row += 1
        if entry.password_history:
            ttk.Button(d, text=f"Password history ({len(entry.password_history)})",
                       command=lambda: PasswordHistoryDialog(self, self.app, entry).show()).grid(
                row=row, column=0, columnspan=2, sticky="w", pady=(8, 0))

    # ----------------------------------------------------------------- actions
    def flash(self, text: str, seconds: int = 6) -> None:
        self.status.configure(text=text)
        if self._status_job:
            self.after_cancel(self._status_job)
        self._status_job = self.after(seconds * 1000, lambda: self.status.configure(text=""))

    def _copy(self, value: str, what: str, secret: bool) -> None:
        if not value:
            return
        if secret:
            seconds = self.app.copy_secret(value)
            self.flash(f"{what} copied. The clipboard will be cleared in {seconds} s.", seconds)
        else:
            self.app.root.clipboard_clear()
            self.app.root.clipboard_append(value)
            self.flash(f"{what} copied.")

    def copy_password(self) -> None:
        entry = self._selected()
        if entry and entry.password:
            self._copy(entry.password, "Password", True)

    def copy_totp(self) -> None:
        entry = self._selected()
        if not entry:
            return
        if not entry.totp:
            self.flash("This item has no 2FA key. Edit it to add one.")
            return
        try:
            code, remaining, _period = totp.current_code(entry.totp)
        except totp.TotpError as exc:
            self.flash(f"Can't make a 2FA code: {exc}", 10)
            return
        self._copy(code, f"2FA code (valid {remaining} more s)", True)

    def copy_username(self) -> None:
        entry = self._selected()
        if entry and entry.login_name:
            self._copy(entry.login_name, "Username", False)

    def _open(self, url: str) -> None:
        if "://" not in url:
            url = f"https://{url}"
        if url.lower().startswith(("http://", "https://")):
            webbrowser.open(url)
        else:
            self.flash("Only http(s) links can be opened.")

    def open_url(self) -> None:
        entry = self._selected()
        if entry and entry.urls:
            self._open(entry.urls[0])

    def _save_guard(self, action) -> bool:
        try:
            action()
            return True
        except (OSError, VaultCryptoError) as exc:
            self.app.error("Could not save", f"The vault could not be saved:\n{exc}")
            return False

    def new_entry(self) -> None:
        if not self.app.unlocked:
            return
        folder = self.folder_var.get()
        template = Entry(title="", folder="" if folder == ALL_FOLDERS else folder)
        dialog = EntryDialog(self, self.app, template, self.vault.folders())
        dialog.title("New item")
        result = dialog.show()
        if result and self.app.unlocked and self._save_guard(lambda: self.vault.add_entry(result)):
            self.refresh(select_id=result.id)
            self.flash(f"Added '{result.title}'.")

    def edit_entry(self, entry_id: str | None = None) -> None:
        entry = self.vault.get_entry(entry_id) if entry_id and self.app.unlocked else self._selected()
        if not entry:
            return
        result = EntryDialog(self, self.app, copy.deepcopy(entry), self.vault.folders()).show()
        outcome = {}
        if result and self.app.unlocked and self._save_guard(
                lambda: outcome.update(existed=self.vault.update_entry(result))):
            self.refresh(select_id=result.id)
            if outcome.get("existed", True):
                self.flash(f"Saved '{result.title}'.")
            else:
                self.flash(f"Saved '{result.title}'. It had been deleted outside this window (for example by "
                           "another copy of the app), so it was added back.", 12)
            if self.report_window is not None and self.report_window.winfo_exists():
                self.report_window.refresh()

    def delete_entry(self) -> None:
        entry = self._selected()
        if not entry:
            return
        if self.app.confirm("Delete item", f"Delete '{entry.title}'?\n\nThis can't be undone.", warning=True):
            if self.app.unlocked and self._save_guard(lambda: self.vault.delete_entry(entry.id)):
                self.selected_id = None
                self.refresh()
                self.flash(f"Deleted '{entry.title}'.")

    def generator(self) -> None:
        if self.app.unlocked:
            GeneratorDialog(self, self.app).show()

    def security_report(self) -> None:
        if not self.app.unlocked:
            return
        if self.report_window is not None and self.report_window.winfo_exists():
            self.report_window.refresh()
            self.report_window.lift()
            return
        self.report_window = SecurityReportWindow(self, self.app, on_edit=self.edit_entry,
                                                  on_estimate=self.crack_estimate)

    def crack_estimate(self, entry_id: str | None = None) -> None:
        """Average time to brute-force the selected item's password on typical hardware."""
        entry = self.vault.get_entry(entry_id) if entry_id and self.app.unlocked else self._selected()
        if not entry:
            return
        if not entry.password:
            self.flash(f"'{entry.title}' has no password to analyse.")
            return
        CrackTimeDialog(self, self.app, entry).show()

    def settings(self) -> None:
        if not self.app.unlocked:
            return
        result = SettingsDialog(self, self.app).show()
        if result and self.app.unlocked:
            previous = dict(self.vault.settings)
            self.vault.settings.update(result)
            if not self._save_guard(self.vault.save):
                self.vault.settings = previous

    def change_master(self) -> None:
        if not self.app.unlocked:
            return
        result = ChangeMasterDialog(self, self.app).show()
        if not result or not self.app.unlocked:
            return
        current, new = result
        self.app.root.configure(cursor="watch")
        self.app.root.update_idletasks()
        # The PIN is stored sealed with the vault key; read it now so it can be resealed with the new key.
        sealed = pinlock.load_sealed(self.vault.path)
        old_key = self.vault.key_copy()
        pin = pinlock.unseal_pin(sealed, old_key) if sealed else None
        crypto.wipe(old_key)
        try:
            self.vault.change_master_password(current, new)
        except VaultKeyChangedError:
            self.app.root.configure(cursor="")
            self.app.lock("The vault file's master password was changed in another program, so it wasn't changed "
                          "here. Unlock with the new master password.")
            return
        except WrongPasswordError:
            self.app.error("Change master password", "The current master password is incorrect.")
        except (OSError, VaultCryptoError) as exc:
            self.app.error("Change master password", f"Could not change the password:\n{exc}")
        else:
            if pin:
                self.app.set_pin(pin)
            elif sealed:
                self.app.disable_pin()
            self.app.info("Change master password", "Your master password has been changed and the vault "
                                                    "re-encrypted with a new key.")
        finally:
            self.app.root.configure(cursor="")

    def import_data(self) -> None:
        if not self.app.unlocked:
            return
        path = self.app.ask_open_file(title="Import passwords", filetypes=IMPORT_FILETYPES)
        if not path or not self.app.unlocked:
            return

        def ask_secret(kind: str, name: str) -> str | None:
            if kind == "pgp":
                return self.app.ask_secret("PGP-encrypted export (Proton Pass)",
                                           "Enter the passphrase chosen when exporting (in Proton Pass or this "
                                           f"app):\n{name}")
            if kind == "bitwarden":
                return self.app.ask_secret("Encrypted .json (Bitwarden)",
                                           "Enter the password chosen when exporting (in Bitwarden or this "
                                           f"app):\n{name}")
            return self.app.ask_secret("Password-protected archive", f"Enter the password for:\n{name}")

        self.app.root.configure(cursor="watch")
        self.app.root.update_idletasks()
        try:
            result = importers.import_file(path, ask_secret)
        except importers.ImportCancelled:
            return
        except importers.ImportFailed as exc:
            self.app.error("Import failed", str(exc))
            return
        except OSError as exc:
            self.app.error("Import failed", f"Could not read the file:\n{exc}")
            return
        finally:
            self.app.root.configure(cursor="")
        if not self.app.unlocked:
            return
        if not result.entries:
            self.app.error("Nothing to import", "No items were found.\n\n" + "\n".join(result.warnings[:10]))
            return

        duplicates = self.vault.count_duplicates(result.entries)
        options = ImportPreviewDialog(self, result, duplicates, os.path.basename(path)).show()
        if not options or not self.app.unlocked:
            return
        if options["folder"]:
            for entry in result.entries:
                entry.folder = options["folder"]
        outcome: dict = {}

        def do_import():
            outcome["added"], outcome["skipped"] = self.vault.add_entries(
                result.entries, skip_duplicates=options["skip_duplicates"])

        if not self._save_guard(do_import):
            return
        self.refresh()
        message = f"Imported {outcome['added']} item(s)."
        if outcome["skipped"]:
            message += f" Skipped {outcome['skipped']} duplicate(s)."
        self.flash(message, 10)
        if result.plaintext_on_disk:
            if self.app.confirm(
                    "Delete the export file?",
                    f"{message}\n\nThe file you imported contains your passwords in plain, readable form:\n"
                    f"{path}\n\nDelete it now? (Also empty the Recycle Bin and remove any other copies, "
                    "e.g. in Downloads.)", warning=True):
                try:
                    os.remove(path)
                    self.flash(f"{message} Export file deleted.", 10)
                except OSError as exc:
                    self.app.error("Could not delete", f"The file could not be deleted:\n{exc}")
        else:
            self.app.info("Import complete", message)
        if options["open_report"] and self.app.unlocked:
            self.security_report()

    def _master_password_ok(self, password: str) -> bool:
        self.app.root.configure(cursor="watch")
        self.app.root.update_idletasks()
        try:
            return self.vault.verify_master_password(password)
        finally:
            self.app.root.configure(cursor="")

    def export_data(self) -> None:
        """An encrypted export (Bitwarden .json / Proton Pass PGP .zip, with a passphrase of its own) or an
        unencrypted CSV/JSON one - each after the master password again."""
        if not self.app.unlocked:
            return
        kind = ExportDialog(self, self.app).show()
        if not kind or not self.app.unlocked:
            return
        if kind in ENCRYPTED_EXPORTS:
            self._export_encrypted(kind)
            return

        label = kind.upper()
        password = self.app.ask_secret(
            "Export without encryption?",
            f"The {label} file will NOT be encrypted: anyone who gets it can read every password.\n\n"
            "Enter your master password to continue.")
        if not password or not self.app.unlocked:
            return
        if not self._master_password_ok(password):
            self.app.error("Export", "That isn't the master password. Nothing was exported.")
            return
        today = time.strftime("%Y-%m-%d")
        path = self.app.ask_save_file(title=f"Export {label} (unencrypted)", defaultextension=f".{kind}",
                                      initialfile=f"Password Vault export {today}.{kind}",
                                      filetypes=[(f"{label} file", f"*.{kind}"), ("All files", "*.*")])
        if not path or not self.app.unlocked:
            return
        entries = list(self.vault.entries)
        try:
            exporters.write_text_file(path, exporters.to_csv(entries) if kind == "csv" else exporters.to_json(entries),
                                      vault_path=self.vault.path)
        except OSError as exc:
            self.app.error("Export", f"Could not save the file:\n{exc}")
            return
        self.flash(f"Exported {len(entries)} item(s) to {path} (not encrypted).", 12)
        self.app.info("Export complete",
                      f"Saved {len(entries)} item(s) to:\n{path}\n\nThis file is NOT encrypted. Import it where you need "
                      "it, then delete it (and empty the Recycle Bin).")

    def _export_encrypted(self, kind: str) -> None:
        answer = ExportPassphraseDialog(self, self.app, kind).show()
        if not answer or not self.app.unlocked:
            return
        master, passphrase = answer
        if not self._master_password_ok(master):
            self.app.error("Export", "That isn't the master password. Nothing was exported.")
            return
        today = time.strftime("%Y-%m-%d")
        if kind == "bitwarden":
            ext, manager, how = ".json", "Bitwarden", 'In Bitwarden, import it as "Bitwarden (json)".'
        else:
            ext, manager, how = ".zip", "Proton Pass", 'In Proton Pass, import it as "Proton Pass".'
        path = self.app.ask_save_file(title=f"Export {ENCRYPTED_EXPORTS[kind]}", defaultextension=ext,
                                      initialfile=f"Password Vault export {today} (for {manager}){ext}",
                                      filetypes=[(ENCRYPTED_EXPORTS[kind], f"*{ext}"), ("All files", "*.*")])
        if not path or not self.app.unlocked:
            return
        entries = list(self.vault.entries)
        self.app.root.configure(cursor="watch")
        self.app.root.update_idletasks()
        try:
            data = (exporters.to_bitwarden_encrypted(entries, passphrase) if kind == "bitwarden"
                    else exporters.to_proton_pgp_zip(entries, passphrase))
            exporters.write_file(path, data, vault_path=self.vault.path)
        except OSError as exc:
            self.app.error("Export", f"Could not save the file:\n{exc}")
            return
        finally:
            self.app.root.configure(cursor="")
        self.flash(f"Exported {len(entries)} item(s) to {path} (encrypted).", 12)
        self.app.info("Export complete",
                      f"Saved {len(entries)} item(s), encrypted with your export passphrase, to:\n{path}\n\n{how} "
                      "This app imports it too (Import...), on Windows, Linux or Android.\n\nForget the passphrase and the "
                      "file can't be opened by anyone - keep it safe.")


# ===================================================================== start
def _windows_setup() -> None:
    """Crisp text on high-DPI screens, and our own taskbar icon/grouping."""
    try:
        import ctypes

        ctypes.windll.shcore.SetProcessDpiAwareness(1)
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("LocalPasswordVault.App")
    except (AttributeError, OSError):
        pass


def run(vault_path: Path) -> None:
    _windows_setup()
    try:  # if a browser is connected to an exe that was moved, point it here
        from .. import browser_setup

        browser_setup.refresh_if_moved()
    except Exception:
        pass
    # The class name links the window to the app's menu entry on Linux (StartupWMClass in its .desktop file).
    root = tk.Tk(className=WINDOW_CLASS)
    root.withdraw()  # build and theme everything before the window appears
    app = VaultApp(root, vault_path)
    theme.reveal(root)
    if app.start_zoomed:
        set_zoomed(root)
    root.mainloop()


WINDOW_CLASS = "LocalPasswordVault"


def is_zoomed(root: tk.Tk) -> bool:
    """Maximized? (Windows has a "zoomed" window state; on Linux it is a window attribute.)"""
    try:
        if sys.platform == "win32":
            return root.state() == "zoomed"
        return bool(int(root.attributes("-zoomed")))
    except (tk.TclError, ValueError):
        return False


def set_zoomed(root: tk.Tk) -> None:
    try:
        if sys.platform == "win32":
            root.state("zoomed")
        else:
            root.attributes("-zoomed", True)
    except tk.TclError:
        pass
