"""Dialog windows: item editor, generator, import preview, security report, settings, appearance."""

from __future__ import annotations

import math
import threading
import time
import tkinter as tk
from tkinter import ttk
from typing import TYPE_CHECKING, Callable
from urllib.parse import urlparse

from .. import appconfig, cracktime, crypto, entropy, pinlock, totp
from ..generator import (DEFAULT_SYMBOLS, MAX_LENGTH, MIN_LENGTH, GeneratorOptions, generate_password,
                         generator_entropy_bits)
from ..importers import ImportResult
from ..models import ITEM_TYPE_LABELS, CustomField, Entry
from . import theme
from .widgets import (MASK, ColorSwatches, Dialog, PasswordField, ReadOnlyText, StrengthMeter, TextArea,
                      ThemedListbox, center_on, fmt_time)

if TYPE_CHECKING:
    from .app import VaultApp

_LABEL_TO_TYPE = {label: key for key, label in ITEM_TYPE_LABELS.items()}
MIN_MASTER_LENGTH = 12


def master_password_problem(password: str, confirm: str) -> str | None:
    """Validation shared by 'create vault' and 'change master password'."""
    if len(password) < MIN_MASTER_LENGTH:
        return f"The master password must be at least {MIN_MASTER_LENGTH} characters long."
    if password != confirm:
        return "The two passwords don't match."
    report = entropy.analyze_password(password)
    if report.score < 2:
        return (f"That master password is rated {report.rating} ({report.effective_bits:.0f} bits). "
                "Use a longer passphrase or more varied characters - it protects everything else.")
    return None


# ================================================================ item editor
class EntryDialog(Dialog):
    def __init__(self, parent, app: "VaultApp", entry: Entry | None, folders: list[str]):
        super().__init__(parent, "Edit item" if entry else "New item", resizable=True)
        self.app = app
        self.entry = entry if entry is not None else Entry(title="")
        e = self.entry
        b = self.body
        b.columnconfigure(1, weight=1)

        self.title_var = tk.StringVar(value=e.title)
        self.type_var = tk.StringVar(value=ITEM_TYPE_LABELS.get(e.item_type, "Other"))
        self.folder_var = tk.StringVar(value=e.folder)
        self.username_var = tk.StringVar(value=e.username)
        self.email_var = tk.StringVar(value=e.email)
        self.password_var = tk.StringVar(value=e.password)
        self.totp_var = tk.StringVar(value=e.totp)
        self.custom = [CustomField(cf.name, cf.value, cf.hidden) for cf in e.custom_fields]

        def label(text: str, row: int, top: bool = False) -> None:
            ttk.Label(b, text=text).grid(row=row, column=0, sticky="nw" if top else "w", padx=(0, 10), pady=4)

        label("Title", 0)
        title_entry = ttk.Entry(b, textvariable=self.title_var, width=46)
        title_entry.grid(row=0, column=1, columnspan=2, sticky="ew", pady=4)
        label("Type", 1)
        ttk.Combobox(b, textvariable=self.type_var, values=list(ITEM_TYPE_LABELS.values()),
                     state="readonly", width=18).grid(row=1, column=1, sticky="w", pady=4)
        label("Folder", 2)
        ttk.Combobox(b, textvariable=self.folder_var, values=folders, width=32).grid(
            row=2, column=1, sticky="w", pady=4)
        label("Username", 3)
        ttk.Entry(b, textvariable=self.username_var).grid(row=3, column=1, columnspan=2, sticky="ew", pady=4)
        label("Email", 4)
        ttk.Entry(b, textvariable=self.email_var).grid(row=4, column=1, columnspan=2, sticky="ew", pady=4)
        label("Password", 5)
        PasswordField(b, self.password_var, width=34).grid(row=5, column=1, sticky="ew", pady=4)
        ttk.Button(b, text="Generate...", command=self._generate).grid(row=5, column=2, padx=(6, 0))
        self.meter = StrengthMeter(b, width=150)
        self.meter.grid(row=6, column=1, columnspan=2, sticky="w")
        label("Websites\n(one per line)", 7, top=True)
        self.urls_text = TextArea(b, height=3, width=46, wrap="none")
        self.urls_text.grid(row=7, column=1, columnspan=2, sticky="ew", pady=4)
        self.urls_text.insert("1.0", "\n".join(e.urls))
        label("2FA key", 8, top=True)
        totp_box = ttk.Frame(b)
        totp_box.grid(row=8, column=1, columnspan=2, sticky="ew", pady=4)
        totp_box.columnconfigure(0, weight=1)
        PasswordField(totp_box, self.totp_var, width=34).grid(row=0, column=0, sticky="ew")
        scan = ttk.Frame(totp_box)
        scan.grid(row=1, column=0, sticky="w", pady=(4, 0))
        ttk.Label(scan, text="Read the QR code:").pack(side="left", padx=(0, 6))
        for text, source in (("From screen", "screen"), ("Copied picture", "clipboard"), ("Picture file...", "file")):
            ttk.Button(scan, text=text, command=lambda s=source: self._scan_qr(s)).pack(side="left", padx=(0, 4))
        # Says whether the key works and shows the current code, so a typo is caught before saving.
        self.totp_status = ttk.Label(totp_box, text="", style="Muted.TLabel", wraplength=420, justify="left")
        self.totp_status.grid(row=2, column=0, sticky="w", pady=(2, 0))
        self._totp_job = None
        label("Notes", 9, top=True)
        self.notes_text = TextArea(b, height=5, width=46)
        self.notes_text.grid(row=9, column=1, columnspan=2, sticky="nsew", pady=4)
        self.notes_text.insert("1.0", e.notes)
        b.rowconfigure(9, weight=1)

        label("Extra fields", 10, top=True)
        fields = ttk.Frame(b)
        fields.grid(row=10, column=1, columnspan=2, sticky="ew", pady=4)
        fields.columnconfigure(0, weight=1)
        self.fields_tree = ttk.Treeview(fields, columns=("name", "value"), show="headings", height=3)
        self.fields_tree.heading("name", text="Name")
        self.fields_tree.heading("value", text="Value")
        self.fields_tree.column("name", width=140)
        self.fields_tree.column("value", width=220)
        self.fields_tree.grid(row=0, column=0, sticky="ew")
        self.fields_tree.bind("<Double-1>", lambda _e: self._edit_field())
        buttons = ttk.Frame(fields)
        buttons.grid(row=0, column=1, sticky="n", padx=(6, 0))
        for text, cmd in (("Add", self._add_field), ("Edit", self._edit_field), ("Remove", self._remove_field)):
            ttk.Button(buttons, text=text, command=cmd, width=8).pack(pady=(0, 3))
        self._refresh_fields()

        self.button_row(11, [("Cancel", self.cancel), ("Save", self._save)])
        for var in (self.password_var, self.title_var, self.username_var, self.email_var):
            var.trace_add("write", lambda *_: self._update_meter())
        self.totp_var.trace_add("write", lambda *_: self._update_totp())
        self.bind("<Control-s>", lambda _e: self._save())
        self._update_meter()
        self._update_totp()
        title_entry.focus_set()

    def _update_totp(self) -> None:
        if self._totp_job:
            self.after_cancel(self._totp_job)
            self._totp_job = None
        value = self.totp_var.get().strip()
        if not value:
            self.totp_status.configure(
                style="Muted.TLabel",
                text="Optional. To use this vault as your authenticator app, turn on two-factor authentication on the "
                     "website and choose 'authenticator app'. While it shows the QR code, click From screen - or "
                     "paste the setup key it shows (often under 'Can't scan the QR code?').")
            return
        try:
            totp.check_new(value)
            code, remaining, _period = totp.current_code(value)
        except totp.TotpError as exc:
            self.totp_status.configure(style="Warning.TLabel", text=str(exc))
            return
        self.totp_status.configure(style="Success.TLabel",
                                   text=f"Works - current code {totp.format_code(code)} (changes in {remaining} s). "
                                        "Enter it on the website to finish turning on 2FA.")
        self._totp_job = self.after(1005 - int(time.time() * 1000) % 1000, self._update_totp)

    def destroy(self) -> None:
        if getattr(self, "_totp_job", None):
            self.after_cancel(self._totp_job)
            self._totp_job = None
        super().destroy()

    def _scan_qr(self, source: str) -> None:
        """Fill the 2FA key from the website's QR code (and an empty title/username from it, like Android)."""
        try:
            from .. import qrscan
        except ImportError:
            self.app.error("Scan QR code", "QR code reading isn't available in this copy of the app.", parent=self)
            return
        try:
            if source == "screen":
                scanned = self._scan_screen(qrscan)
            elif source == "clipboard":
                scanned = qrscan.from_clipboard()
            else:
                path = self.app.ask_open_file(
                    title="Open a picture of the QR code",
                    filetypes=[("Pictures", "*.png *.jpg *.jpeg *.bmp *.gif *.webp *.tif *.tiff"), ("All files", "*.*")])
                if not path:
                    return
                scanned = qrscan.from_file(path)
        except qrscan.QrScanError as exc:
            self.app.error("Scan QR code", str(exc), parent=self)
            return
        except ImportError:
            self.app.error("Scan QR code", "QR code reading isn't available in this copy of the app.", parent=self)
            return
        self.totp_var.set(scanned.link)
        if not self.title_var.get().strip() and scanned.issuer:
            self.title_var.set(scanned.issuer)
        if not self.username_var.get().strip() and not self.email_var.get().strip() and scanned.account:
            (self.email_var if "@" in scanned.account else self.username_var).set(scanned.account)

    def _scan_screen(self, qrscan):
        """Make this app's windows invisible for a moment so they don't cover the QR code, and look."""
        windows = [self.app.root]
        stack = list(self.app.root.winfo_children())
        while stack:
            widget = stack.pop()
            if isinstance(widget, tk.Toplevel):
                windows.append(widget)
            stack.extend(widget.winfo_children())
        previous = []
        for window in windows:
            try:
                previous.append((window, float(window.attributes("-alpha"))))
                window.attributes("-alpha", 0.0)
            except tk.TclError:
                pass
        self.configure(cursor="watch")
        try:
            self.update()
            time.sleep(0.35)  # let the system redraw what's underneath
            return qrscan.from_screen()
        finally:
            for window, alpha in previous:
                try:
                    window.attributes("-alpha", alpha)
                except tk.TclError:
                    pass
            self.configure(cursor="")
            self.lift()
            self.focus_force()

    def _urls(self) -> list[str]:
        return [line.strip() for line in self.urls_text.get("1.0", "end").splitlines() if line.strip()]

    def _update_meter(self) -> None:
        inputs = entropy.user_inputs_for(self.title_var.get(), self.username_var.get(),
                                         self.email_var.get(), self._urls())
        self.meter.show_password(self.password_var.get(), inputs)

    def _generate(self) -> None:
        GeneratorDialog(self, self.app, on_use=self.password_var.set).show()

    # -- custom fields
    def _refresh_fields(self) -> None:
        self.fields_tree.delete(*self.fields_tree.get_children())
        for i, cf in enumerate(self.custom):
            self.fields_tree.insert("", "end", iid=str(i), values=(cf.name, MASK * 8 if cf.hidden else cf.value))

    def _selected_field(self) -> int | None:
        sel = self.fields_tree.selection()
        return int(sel[0]) if sel else None

    def _add_field(self) -> None:
        result = CustomFieldDialog(self, None).show()
        if result:
            self.custom.append(result)
            self._refresh_fields()

    def _edit_field(self) -> None:
        index = self._selected_field()
        if index is None:
            return
        result = CustomFieldDialog(self, self.custom[index]).show()
        if result:
            self.custom[index] = result
            self._refresh_fields()

    def _remove_field(self) -> None:
        index = self._selected_field()
        if index is not None:
            del self.custom[index]
            self._refresh_fields()

    def _save(self) -> None:
        e = self.entry
        urls = self._urls()
        title = self.title_var.get().strip()
        if not title and urls:
            try:
                title = urlparse(urls[0] if "://" in urls[0] else f"https://{urls[0]}").hostname or ""
            except ValueError:
                title = ""
        title = title or self.username_var.get().strip() or self.email_var.get().strip()
        if not title:
            self.app.error("Missing title", "Please enter a title for this item.", parent=self)
            return
        new_totp = self.totp_var.get().strip()
        if new_totp and new_totp != e.totp.strip():  # an unchanged (e.g. imported) value is never blocked
            try:
                totp.check_new(new_totp)
            except totp.TotpError as exc:
                self.app.error("2FA key", f"{exc}\n\nFix the 2FA key or clear it before saving.", parent=self)
                return
        e.title = title
        e.item_type = _LABEL_TO_TYPE.get(self.type_var.get(), "other")
        e.folder = self.folder_var.get().strip()
        e.username = self.username_var.get().strip()
        e.email = self.email_var.get().strip()
        e.set_password(self.password_var.get())
        e.urls = urls
        e.totp = new_totp
        e.notes = self.notes_text.get("1.0", "end-1c")
        e.custom_fields = self.custom
        e.touch()
        self.result = e
        self.destroy()


class CustomFieldDialog(Dialog):
    def __init__(self, parent, field: CustomField | None):
        super().__init__(parent, "Extra field")
        b = self.body
        self.name_var = tk.StringVar(value=field.name if field else "")
        self.value_var = tk.StringVar(value=field.value if field else "")
        self.hidden_var = tk.BooleanVar(value=field.hidden if field else False)
        ttk.Label(b, text="Name").grid(row=0, column=0, sticky="w", padx=(0, 10), pady=4)
        name = ttk.Entry(b, textvariable=self.name_var, width=36)
        name.grid(row=0, column=1, sticky="ew", pady=4)
        ttk.Label(b, text="Value").grid(row=1, column=0, sticky="w", padx=(0, 10), pady=4)
        self.value_entry = ttk.Entry(b, textvariable=self.value_var, width=36)
        self.value_entry.grid(row=1, column=1, sticky="ew", pady=4)
        ttk.Checkbutton(b, text="Hidden (sensitive value)", variable=self.hidden_var,
                        command=self._toggle).grid(row=2, column=1, sticky="w")
        self.button_row(3, [("Cancel", self.cancel), ("OK", self._ok)], columnspan=2)
        self.bind("<Return>", lambda _e: self._ok())
        self._toggle()
        name.focus_set()

    def _toggle(self) -> None:
        self.value_entry.configure(show=MASK if self.hidden_var.get() else "")

    def _ok(self) -> None:
        if not self.name_var.get().strip():
            return
        self.result = CustomField(self.name_var.get().strip(), self.value_var.get(), self.hidden_var.get())
        self.destroy()


class SecretPrompt(Dialog):
    """Ask for a password/passphrase (e.g. for an encrypted import)."""

    def __init__(self, parent, title: str, prompt: str):
        super().__init__(parent, title)
        self.secret = tk.StringVar()
        ttk.Label(self.body, text=prompt, wraplength=420, justify="left").grid(row=0, column=0, sticky="w")
        field = PasswordField(self.body, self.secret, width=36)
        field.grid(row=1, column=0, sticky="ew", pady=(8, 0))
        field.entry.bind("<Return>", lambda _e: self._ok())
        self.button_row(2, [("Cancel", self.cancel), ("OK", self._ok)], columnspan=1)
        self.after(50, field.focus)

    def _ok(self) -> None:
        self.result = self.secret.get() or None
        self.destroy()


# ================================================================== generator
class GeneratorDialog(Dialog):
    def __init__(self, parent, app: "VaultApp", on_use: Callable[[str], None] | None = None):
        super().__init__(parent, "Password generator")
        self.app = app
        self.on_use = on_use
        saved = app.vault.settings.get("generator") if app.unlocked else None
        opts = GeneratorOptions.from_dict(saved)
        self._saved = opts.to_dict()
        b = self.body
        b.columnconfigure(1, weight=1)

        self.length = tk.IntVar(value=opts.length)
        self._scale_value = tk.DoubleVar(value=opts.length)
        self.lower = tk.BooleanVar(value=opts.lowercase)
        self.upper = tk.BooleanVar(value=opts.uppercase)
        self.digits = tk.BooleanVar(value=opts.digits)
        self.symbols = tk.BooleanVar(value=opts.symbols)
        self.symbol_set = tk.StringVar(value=opts.symbol_set)
        self.exclude_ambiguous = tk.BooleanVar(value=opts.exclude_ambiguous)
        self.password = tk.StringVar()

        ttk.Label(b, text=f"Length ({MIN_LENGTH}-{MAX_LENGTH})").grid(row=0, column=0, sticky="w", pady=4)
        ttk.Scale(b, from_=MIN_LENGTH, to=MAX_LENGTH, variable=self._scale_value, length=260,
                  command=self._on_scale).grid(row=0, column=1, sticky="ew", padx=8)
        ttk.Spinbox(b, from_=MIN_LENGTH, to=MAX_LENGTH, textvariable=self.length, width=5,
                    command=self._on_spin).grid(row=0, column=2, sticky="w")

        checks = ttk.Frame(b)
        checks.grid(row=1, column=0, columnspan=3, sticky="w", pady=(8, 0))
        ttk.Checkbutton(checks, text="Uppercase (A-Z)", variable=self.upper, command=self.regenerate).grid(
            row=0, column=0, sticky="w", padx=(0, 18))
        ttk.Checkbutton(checks, text="Lowercase (a-z)", variable=self.lower, command=self.regenerate).grid(
            row=0, column=1, sticky="w")
        ttk.Checkbutton(checks, text="Digits (0-9)", variable=self.digits, command=self.regenerate).grid(
            row=1, column=0, sticky="w", padx=(0, 18))
        sym = ttk.Frame(checks)
        sym.grid(row=1, column=1, sticky="w")
        ttk.Checkbutton(sym, text="Symbols", variable=self.symbols, command=self.regenerate).pack(side="left")
        symbol_entry = ttk.Entry(sym, textvariable=self.symbol_set, width=30, font="LPVMono")
        symbol_entry.pack(side="left", padx=(6, 0))
        symbol_entry.bind("<KeyRelease>", lambda _e: self.regenerate())
        ttk.Button(sym, text="Reset", width=6,
                   command=lambda: (self.symbol_set.set(DEFAULT_SYMBOLS), self.regenerate())).pack(side="left", padx=4)
        ttk.Checkbutton(checks, text="Avoid look-alike characters (I l 1 | O 0 o)", variable=self.exclude_ambiguous,
                        command=self.regenerate).grid(row=2, column=0, columnspan=2, sticky="w")

        ttk.Separator(b).grid(row=2, column=0, columnspan=3, sticky="ew", pady=12)
        out = ttk.Entry(b, textvariable=self.password, font="LPVMonoLarge", width=46, state="readonly")
        out.grid(row=3, column=0, columnspan=3, sticky="ew")
        self.meter = StrengthMeter(b, width=200, detail=False)
        self.meter.grid(row=4, column=0, columnspan=3, sticky="w", pady=(8, 0))
        self.info = ttk.Label(b, text="", style="Muted.TLabel", wraplength=520, justify="left")
        self.info.grid(row=5, column=0, columnspan=3, sticky="w", pady=(4, 0))

        buttons = [("Regenerate", self.regenerate), ("Copy", self._copy)]
        if on_use:
            buttons.append(("Use password", self._use))
        buttons.append(("Close", self.cancel))
        self.button_row(6, buttons, primary=2 if on_use else 1)
        self.bind("<Return>", lambda _e: self._use() if on_use else self.regenerate())
        self.regenerate()

    def _on_scale(self, value: str) -> None:
        length = int(round(float(value)))
        if length != self.length.get():
            self.length.set(length)
            self.regenerate()

    def _on_spin(self) -> None:
        self._scale_value.set(self._length())
        self.regenerate()

    def _length(self) -> int:
        try:
            value = int(self.length.get())
        except (tk.TclError, ValueError):
            value = MIN_LENGTH
        return min(max(value, MIN_LENGTH), MAX_LENGTH)

    def options(self) -> GeneratorOptions:
        return GeneratorOptions(
            length=self._length(), lowercase=self.lower.get(), uppercase=self.upper.get(),
            digits=self.digits.get(), symbols=self.symbols.get(), symbol_set=self.symbol_set.get(),
            exclude_ambiguous=self.exclude_ambiguous.get())

    def regenerate(self) -> None:
        opts = self.options()
        try:
            password = generate_password(opts)
        except ValueError as exc:
            self.password.set("")
            self.meter.show_report(None)
            self.info.configure(text=str(exc), style="Danger.TLabel")
            return
        self.password.set(password)
        bits = generator_entropy_bits(opts)
        _score, rating = entropy.rating_for_bits(bits)
        self.meter.show_report(None, bits=bits, rating=rating)
        self.info.configure(
            style="Muted.TLabel",
            text=(f"Entropy: {bits:.1f} bits ({opts.length} characters drawn at random from "
                  f"{round(2 ** (bits / opts.length))} possibilities each). Brute-forcing it offline at "
                  f"10 billion guesses/second would take {entropy.crack_time(bits, entropy.OFFLINE_GUESSES_PER_SECOND)}."))

    def _copy(self) -> None:
        if self.password.get():
            seconds = self.app.copy_secret(self.password.get())
            self.info.configure(text=f"Copied. The clipboard will be cleared in {seconds} seconds.",
                                style="Success.TLabel")

    def _use(self) -> None:
        if self.password.get() and self.on_use:
            self.on_use(self.password.get())
            self.destroy()

    def destroy(self) -> None:
        self._remember_options()
        super().destroy()

    def _remember_options(self) -> None:
        try:
            current = self.options().to_dict()
        except tk.TclError:
            return
        if self.app.unlocked and current != self._saved:
            self.app.vault.settings["generator"] = current
            self._saved = current
            try:
                self.app.vault.save()
            except (OSError, crypto.VaultCryptoError):
                pass  # only the generator's options weren't remembered; the 2-second check locks if needed


# ============================================================== import preview
class ImportPreviewDialog(Dialog):
    def __init__(self, parent, result: ImportResult, duplicates: int, filename: str):
        super().__init__(parent, "Import preview", resizable=True)
        b = self.body
        b.columnconfigure(0, weight=1)
        counts = result.counts_by_type()
        breakdown = ", ".join(f"{ITEM_TYPE_LABELS.get(t, t)}: {n}" for t, n in counts.most_common())
        with_pw = sum(1 for e in result.entries if e.password)
        ttk.Label(b, text=f"Found {len(result.entries)} item(s) in {filename}", style="Title.TLabel").grid(
            row=0, column=0, sticky="w")
        ttk.Label(b, text=f"{breakdown}  -  {with_pw} with passwords", style="Muted.TLabel").grid(
            row=1, column=0, sticky="w", pady=(2, 10))

        ttk.Label(b, text="Sources").grid(row=2, column=0, sticky="w")
        sources = ReadOnlyText(b, height=min(4, max(1, len(result.sources))), width=80)
        sources.set_text("\n".join(result.sources))
        sources.grid(row=3, column=0, sticky="ew", pady=(2, 8))
        row = 4
        if result.warnings:
            ttk.Label(b, text=f"Notes and warnings ({len(result.warnings)})").grid(row=row, column=0, sticky="w")
            warn = ReadOnlyText(b, height=min(6, len(result.warnings) + 1), width=80)
            warn.set_text("\n".join(f"- {w}" for w in result.warnings))
            warn.grid(row=row + 1, column=0, sticky="nsew", pady=(2, 8))
            b.rowconfigure(row + 1, weight=1)
            row += 2

        options = ttk.Frame(b)
        options.grid(row=row, column=0, sticky="ew")
        self.skip_dupes = tk.BooleanVar(value=True)
        self.folder = tk.StringVar()
        self.open_report = tk.BooleanVar(value=True)
        dup_text = (f"Skip {duplicates} item(s) that are already in the vault" if duplicates
                    else "Skip items that are already in the vault (none found)")
        ttk.Checkbutton(options, text=dup_text, variable=self.skip_dupes).grid(row=0, column=0, columnspan=2, sticky="w")
        ttk.Label(options, text="Put everything in folder:").grid(row=1, column=0, sticky="w", pady=6)
        ttk.Entry(options, textvariable=self.folder, width=30).grid(row=1, column=1, sticky="w", padx=6)
        ttk.Label(options, text="(leave blank to keep the original vault/folder names)", style="Muted.TLabel").grid(
            row=2, column=0, columnspan=2, sticky="w")
        ttk.Checkbutton(options, text="Analyse password strength after importing", variable=self.open_report).grid(
            row=3, column=0, columnspan=2, sticky="w", pady=(6, 0))
        self.button_row(row + 1, [("Cancel", self.cancel), (f"Import {len(result.entries)} item(s)", self._ok)],
                        columnspan=1)

    def _ok(self) -> None:
        self.result = {"skip_duplicates": self.skip_dupes.get(), "folder": self.folder.get().strip(),
                       "open_report": self.open_report.get()}
        self.destroy()


# ===================================================================== export
ENCRYPTED_EXPORTS = {"bitwarden": "Encrypted .json (for Bitwarden)", "proton": "PGP .zip (for Proton Pass)"}


class ExportDialog(Dialog):
    """Choose an export. Returns "bitwarden", "proton", "csv" or "json"."""

    def __init__(self, parent, app: "VaultApp"):
        super().__init__(parent, "Export")
        self.app = app
        b = self.body
        wrap = 500
        count = len(app.vault.entries)
        items = f"{count} item{'s' if count != 1 else ''}"

        encrypted = ttk.Labelframe(b, text=f"Encrypted export ({items})", padding=10)
        encrypted.grid(row=0, column=0, sticky="ew")
        ttk.Label(encrypted, wraplength=wrap, justify="left", style="Muted.TLabel", text=(
            "Protected by a passphrase you choose. Both files can also be imported back into this app on Windows, "
            "Linux or Android - keep one somewhere safe as a backup.")).grid(row=0, column=0, sticky="w")
        ttk.Label(encrypted, wraplength=wrap, justify="left", style="Muted.TLabel", text=(
            "Encrypted .json (for Bitwarden): Bitwarden's password-protected export. Keeps folders, notes, extra "
            "fields, 2FA keys and password history.\n"
            "PGP .zip (for Proton Pass): Proton Pass's encrypted export; any PGP program (GnuPG, Kleopatra) can "
            "open it too. No password history; cards and identities become notes with their details.")).grid(
            row=1, column=0, sticky="w", pady=(6, 0))
        buttons = ttk.Frame(encrypted)
        buttons.grid(row=2, column=0, sticky="w", pady=(8, 0))
        ttk.Button(buttons, text=ENCRYPTED_EXPORTS["bitwarden"] + "...", style="Accent.TButton",
                   command=lambda: self._choose("bitwarden")).pack(side="left")
        ttk.Button(buttons, text=ENCRYPTED_EXPORTS["proton"] + "...", style="Accent.TButton",
                   command=lambda: self._choose("proton")).pack(side="left", padx=(6, 0))

        plain = ttk.Labelframe(b, text=f"Unencrypted export ({items})", padding=10)
        plain.grid(row=1, column=0, sticky="ew", pady=(10, 0))
        ttk.Label(plain, wraplength=wrap, justify="left", style="Warning.TLabel", text=(
            "These files contain every password in plain, readable text. Anyone who gets the file can read them. "
            "Use them only to move to another password manager, then delete them.")).grid(row=0, column=0, sticky="w")
        ttk.Label(plain, wraplength=wrap, justify="left", style="Muted.TLabel", text=(
            "CSV: name, url, username, email, password, note, totp, folder, type - most password managers can import "
            "it. JSON: everything, including extra fields and password history. Both can be imported back into this "
            "app on Windows, Linux or Android. You'll be asked for your master password first.")).grid(
            row=1, column=0, sticky="w", pady=(6, 0))
        buttons = ttk.Frame(plain)
        buttons.grid(row=2, column=0, sticky="w", pady=(8, 0))
        ttk.Button(buttons, text="Export CSV...", command=lambda: self._choose("csv")).pack(side="left")
        ttk.Button(buttons, text="Export JSON...", command=lambda: self._choose("json")).pack(side="left", padx=(6, 0))
        self.button_row(2, [("Close", self.cancel)], columnspan=1)

    def _choose(self, kind: str) -> None:
        self.result = kind
        self.destroy()


class ExportPassphraseDialog(Dialog):
    """Master password (checked by the caller) and a new passphrase for an encrypted export.
    Returns (master password, passphrase)."""

    def __init__(self, parent, app: "VaultApp", kind: str):
        super().__init__(parent, ENCRYPTED_EXPORTS[kind])
        self.app = app
        b = self.body
        manager = "Bitwarden" if kind == "bitwarden" else "Proton Pass"
        ttk.Label(b, wraplength=440, justify="left", style="Muted.TLabel", text=(
            f"Choose a passphrase for the file - you'll type it again when importing it (in {manager} or in this "
            "app). Use a different one from your master password: anyone who gets the file can try to guess it, "
            "and an export can be guessed at much faster than your vault.")).grid(
            row=0, column=0, columnspan=2, sticky="w", pady=(0, 8))
        self.master_var = tk.StringVar()
        self.passphrase = tk.StringVar()
        self.confirm = tk.StringVar()
        rows = (("Master password", self.master_var), ("Export passphrase", self.passphrase),
                ("Confirm passphrase", self.confirm))
        for i, (text, var) in enumerate(rows, start=1):
            ttk.Label(b, text=text).grid(row=i, column=0, sticky="w", padx=(0, 10), pady=4)
            field = PasswordField(b, var, width=30)
            field.grid(row=i, column=1, sticky="ew", pady=4)
            field.entry.bind("<Return>", lambda _e: self._ok())
            if i == 1:
                field.focus()
        self.meter = StrengthMeter(b, width=140)
        self.meter.grid(row=4, column=1, sticky="w")
        self.passphrase.trace_add("write", lambda *_: self.meter.show_password(self.passphrase.get()))
        self.status = ttk.Label(b, text="", style="Danger.TLabel", wraplength=440)
        self.status.grid(row=5, column=0, columnspan=2, sticky="w", pady=(6, 0))
        self.button_row(6, [("Cancel", self.cancel), ("Export...", self._ok)], columnspan=2)

    def _ok(self) -> None:
        master, passphrase = self.master_var.get(), self.passphrase.get()
        if not master:
            self.status.configure(text="Enter your master password.")
            return
        problem = export_passphrase_problem(passphrase, self.confirm.get(), master)
        if problem:
            self.status.configure(text=problem)
            return
        self.result = (master, passphrase)
        self.destroy()


def export_passphrase_problem(passphrase: str, confirm: str, master: str) -> str | None:
    if passphrase == master:
        return "Use a different passphrase from your master password."
    problem = master_password_problem(passphrase, confirm)
    return problem.replace("master password", "passphrase").replace("passwords", "passphrases") if problem else None


# ============================================================= security report
class SecurityReportWindow(tk.Toplevel):
    """Non-modal window listing every password with its entropy and problems."""

    FILTERS = ("Needs attention", "All passwords", "Very weak or weak", "Reused", "Strong or very strong")
    COLUMNS = (("title", "Item", 200), ("username", "Username", 150), ("rating", "Rating", 90),
               ("bits", "Effective bits", 95), ("naive", "Charset bits", 90),
               ("offline", "Offline crack time", 150), ("issues", "Issues", 300))

    def __init__(self, parent, app: "VaultApp", on_edit: Callable[[str], None],
                 on_estimate: Callable[[str], None] | None = None):
        super().__init__(parent)
        self.withdraw()
        self.app = app
        self.on_edit = on_edit
        self.on_estimate = on_estimate
        self.title("Password security report")
        self.geometry("1100x620")
        self.minsize(800, 420)
        self.bind("<Escape>", lambda _e: self.destroy())
        self.audit: entropy.VaultAudit | None = None
        self.sort_column = "bits"
        self.sort_reverse = False

        root = ttk.Frame(self, padding=14)
        root.pack(fill="both", expand=True)
        root.columnconfigure(0, weight=1)
        root.rowconfigure(2, weight=1)

        self.summary = ttk.Frame(root)
        self.summary.grid(row=0, column=0, sticky="ew")

        bar = ttk.Frame(root)
        bar.grid(row=1, column=0, sticky="ew", pady=(12, 6))
        ttk.Label(bar, text="Show:").pack(side="left")
        self.filter_var = tk.StringVar(value=self.FILTERS[0])
        combo = ttk.Combobox(bar, textvariable=self.filter_var, values=self.FILTERS, state="readonly", width=24)
        combo.pack(side="left", padx=6)
        combo.bind("<<ComboboxSelected>>", lambda _e: self._populate())
        ttk.Button(bar, text="Refresh", command=self.refresh).pack(side="right")
        ttk.Button(bar, text="Edit item", command=self._edit).pack(side="right", padx=6)
        if on_estimate:
            ttk.Button(bar, text="Brute-force estimate...", command=self._estimate).pack(side="right")

        table = ttk.Frame(root)
        table.grid(row=2, column=0, sticky="nsew")
        table.columnconfigure(0, weight=1)
        table.rowconfigure(0, weight=1)
        self.tree = ttk.Treeview(table, columns=[c[0] for c in self.COLUMNS], show="headings", selectmode="browse")
        for key, text, width in self.COLUMNS:
            self.tree.heading(key, text=text, command=lambda k=key: self._sort(k))
            self.tree.column(key, width=width, anchor="w", stretch=key in ("title", "issues"))
        scroll = ttk.Scrollbar(table, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        scroll.grid(row=0, column=1, sticky="ns")
        self.tree.bind("<<TreeviewSelect>>", lambda _e: self._show_detail())
        self.tree.bind("<Double-1>", lambda _e: self._edit())

        self.detail = ReadOnlyText(root, height=7)
        self.detail.grid(row=3, column=0, sticky="ew", pady=(8, 0))
        self.refresh()
        center_on(self, parent)
        theme.reveal(self)

    def on_theme_change(self) -> None:
        if self.audit is not None:
            self._build_summary()
            self._populate()

    def refresh(self) -> None:
        if not self.app.unlocked:
            self.destroy()
            return
        self.audit = entropy.audit_entries(self.app.vault.entries)
        self._build_summary()
        self._populate()

    def _build_summary(self) -> None:
        for child in self.summary.winfo_children():
            child.destroy()
        a = self.audit
        health_tone = "strong" if a.health_score >= 80 else "fair" if a.health_score >= 50 else "danger"
        left = ttk.Frame(self.summary)
        left.pack(side="left", padx=(0, 26))
        ttk.Label(left, text=f"{a.health_score}%", style=theme.tone_style(health_tone, "Big")).pack(anchor="w")
        ttk.Label(left, text="Vault health\n(strong and unique)", style="Muted.TLabel", justify="left").pack(anchor="w")

        grid = ttk.Frame(self.summary)
        grid.pack(side="left", fill="x")

        def plural(n: int, word: str) -> str:
            return f"{n} {word}{'' if n == 1 else 's'}"

        rows = [
            [(rating, str(a.rating_counts[rating]), theme.RATING_TONES[rating]) for rating in entropy.RATINGS],
            [("Reused", f"{plural(a.reused_entries, 'item')} share {plural(a.reused_passwords, 'password')}"
                        if a.reused_entries else "None", "warning" if a.reused_entries else "muted"),
             ("Average entropy", f"{a.average_bits:.0f} bits", "muted"),
             ("Analysed", f"{plural(len(a.items), 'password')} ({a.without_password} without)", "muted")],
        ]
        for stats in rows:
            line = ttk.Frame(grid)
            line.pack(anchor="w", pady=2)
            for name, value, tone in stats:
                cell = ttk.Frame(line)
                cell.pack(side="left", padx=(0, 34))
                ttk.Label(cell, text=value, style=theme.tone_style(tone, "Stat")).pack(anchor="w")
                ttk.Label(cell, text=name, style="Muted.TLabel").pack(anchor="w")

    def _visible_items(self) -> list[entropy.EntryAudit]:
        which = self.filter_var.get()
        items = list(self.audit.items)
        if which == "Needs attention":
            items = [i for i in items if i.needs_attention]
        elif which == "Very weak or weak":
            items = [i for i in items if i.report.score <= 1]
        elif which == "Reused":
            items = [i for i in items if i.reused_with]
        elif which == "Strong or very strong":
            items = [i for i in items if i.report.score >= 3]
        keys = {
            "title": lambda i: i.title.lower(), "username": lambda i: i.username.lower(),
            "rating": lambda i: i.report.score, "bits": lambda i: i.report.effective_bits,
            "naive": lambda i: i.report.naive_bits, "offline": lambda i: i.report.effective_bits,
            "issues": lambda i: len(i.issues),
        }
        return sorted(items, key=keys[self.sort_column], reverse=self.sort_reverse)

    def _populate(self) -> None:
        selected = self.tree.selection()
        for rating in entropy.RATINGS:
            self.tree.tag_configure(rating, foreground=theme.rating_color(rating))
        self.tree.delete(*self.tree.get_children())
        for item in self._visible_items():
            r = item.report
            self.tree.insert("", "end", iid=item.entry_id, tags=(r.rating,), values=(
                item.title, item.username, r.rating, f"{r.effective_bits:.1f}", f"{r.naive_bits:.1f}",
                r.crack_time_offline, "; ".join(item.issues) or "-"))
        if selected and self.tree.exists(selected[0]):
            self.tree.selection_set(selected[0])
        elif not self.tree.get_children():
            self.detail.set_text("Nothing to show for this filter." if self.audit.items
                                 else "There are no passwords in the vault yet.")
        else:
            self.detail.set_text("Select an item to see why it got its rating.")

    def _sort(self, column: str) -> None:
        self.sort_reverse = not self.sort_reverse if self.sort_column == column else False
        self.sort_column = column
        self._populate()

    def _show_detail(self) -> None:
        sel = self.tree.selection()
        if not sel:
            return
        item = next((i for i in self.audit.items if i.entry_id == sel[0]), None)
        if not item:
            return
        r = item.report
        lines = [
            f"{item.title}: {r.rating}. Effective entropy {r.effective_bits:.1f} bits; charset entropy "
            f"{r.naive_bits:.1f} bits ({r.length} chars from a pool of {r.pool_size}: {', '.join(r.char_classes) or 'none'}).",
            f"Estimated time to crack: offline (10 billion guesses/s) {r.crack_time_offline}; "
            f"online (10 guesses/s) {r.crack_time_online}.",
        ]
        if item.reused_with:
            lines.append(f"This password is also used by {item.reused_with} other item(s). If one site leaks, "
                         "all of them are exposed.")
        if r.patterns:
            lines.append("Guessable parts: " + "; ".join(p.describe() for p in r.patterns))
        lines += [f"- {w}" for w in r.warnings]
        lines += [f"Tip: {s}" for s in r.suggestions]
        self.detail.set_text("\n".join(lines))

    def _edit(self) -> None:
        sel = self.tree.selection()
        if sel:
            self.on_edit(sel[0])

    def _estimate(self) -> None:
        sel = self.tree.selection()
        if sel and self.on_estimate:
            self.on_estimate(sel[0])


# ====================================================== brute-force estimate
def _time_tone(log10_secs: float) -> str:
    """Colour for a brute-force time: red under a day ... dark green beyond a million years."""
    years = log10_secs - math.log10(cracktime.SECONDS_PER_YEAR)
    if log10_secs < math.log10(86400):
        return "danger"
    if years < 0:
        return "warning"
    if years < 3:
        return "fair"
    if years < 6:
        return "success"
    return "strong"


CRACK_FOOTNOTE = ("Average = half of all combinations tried. Speeds are published hashcat benchmarks for each card "
                  "(hashcat 5.1 to 8.0; rigs divided per card) and vary with the exact hardware. Real attacks guess "
                  "smartly first, so the 'smart attacker' time matters most for passwords people made up.")


def _combinations_text(r: entropy.StrengthReport) -> str:
    combinations = cracktime.scientific(r.naive_bits * math.log10(2))
    classes = ", ".join(r.char_classes) or "none"
    return (f"{r.length} characters from a pool of {r.pool_size} ({classes}): {r.pool_size}^{r.length} = about "
            f"{combinations} possible passwords ({r.naive_bits:.1f} bits).")


class CrackTimePanel(ttk.Frame):
    """Hardware + hash pickers, brute-force times and the comparison table for one password.

    Shared by the per-item brute-force window and the password checker.
    """

    def __init__(self, master, app: "VaultApp", wraplength: int = 620):
        super().__init__(master)
        self.app = app
        self.report: entropy.StrengthReport | None = None
        self.columnconfigure(1, weight=1)

        self.scheme_labels = [f"{s.label} - {s.detail}" for s in cracktime.SCHEMES]
        self.hardware = tk.StringVar()
        self.scheme = tk.StringVar(value=self.scheme_labels[0])
        self.combos = {}
        for row, (key, text, var) in enumerate((("hardware", "Attacker's hardware", self.hardware),
                                                ("scheme", "Password protected by", self.scheme))):
            ttk.Label(self, text=text).grid(row=row, column=0, sticky="w", padx=(0, 10), pady=3)
            combo = ttk.Combobox(self, textvariable=var, state="readonly", width=62)
            combo.grid(row=row, column=1, sticky="ew", pady=3)
            combo.bind("<<ComboboxSelected>>", lambda _e: self.update_results())
            self.combos[key] = combo
        self.combos["scheme"].configure(values=self.scheme_labels)
        rate_row = ttk.Frame(self)
        rate_row.grid(row=2, column=1, sticky="ew")
        self.rate_label = ttk.Label(rate_row, text="", style="Muted.TLabel")
        self.rate_label.pack(side="left")
        self.remove_button = ttk.Button(rate_row, text="Remove", style="Small.TButton", command=self._remove_hardware)
        self.remove_button.pack(side="right")
        ttk.Button(rate_row, text="Add my benchmark...", style="Small.TButton",
                   command=self._add_hardware).pack(side="right", padx=(0, 4))
        self._reload_hardware()

        results = ttk.Frame(self)
        results.grid(row=3, column=0, columnspan=2, sticky="ew", pady=(12, 0))
        ttk.Label(results, text="Average time to brute-force", style="Muted.TLabel").grid(row=0, column=0, sticky="w")
        self.average_label = ttk.Label(results, text="")
        self.average_label.grid(row=1, column=0, columnspan=2, sticky="w")
        self.detail_labels = {}
        rows = (("worst", "Trying every combination (worst case)"),
                ("smart", "Smart attacker (common passwords, words and patterns)"),
                ("online", "Online, through the website's login form (~10 guesses/s)"))
        for i, (key, text) in enumerate(rows, start=2):
            ttk.Label(results, text=text, style="Muted.TLabel").grid(row=i, column=0, sticky="w", padx=(0, 16), pady=1)
            self.detail_labels[key] = ttk.Label(results, text="")
            self.detail_labels[key].grid(row=i, column=1, sticky="w", pady=1)
        self.note = ttk.Label(results, text="This password contains guessable patterns, so a smart attacker would "
                                            "crack it much faster than pure brute force.",
                              style="Warning.TLabel", wraplength=wraplength, justify="left")
        self.note.grid(row=5, column=0, columnspan=2, sticky="w", pady=(6, 0))
        # Only the hardware and protection chosen above are shown (no all-hardware comparison table).
        self.update_results()

    def set_report(self, report: entropy.StrengthReport | None) -> None:
        self.report = report
        self.update_results()

    def _has_password(self) -> bool:
        return self.report is not None and self.report.length > 0

    def _reload_hardware(self, select: str | None = None) -> None:
        current = select or (self._selected()[0] if self.hardware.get() else cracktime.DEFAULT_HARDWARE)
        self.hardware_list = list(cracktime.all_hardware())
        self.hardware_labels = [f"{h.label} - {h.detail}" for h in self.hardware_list]
        self.combos["hardware"].configure(values=self.hardware_labels)
        keys = [h.key for h in self.hardware_list]
        self.hardware.set(self.hardware_labels[keys.index(current) if current in keys else 0])

    def _selected(self) -> tuple[str, str]:
        label = self.hardware.get()
        hardware = self.hardware_list[self.hardware_labels.index(label)].key if label in self.hardware_labels \
            else cracktime.DEFAULT_HARDWARE
        scheme = cracktime.SCHEMES[self.scheme_labels.index(self.scheme.get())].key
        return hardware, scheme

    def _add_hardware(self) -> None:
        hardware = BenchmarkDialog(self, self.app).show()
        if hardware:
            cracktime.add_custom_hardware(hardware)
            self.app.save_custom_hardware()
            self._reload_hardware(select=hardware.key)
            self.update_results()

    def _remove_hardware(self) -> None:
        key = self._selected()[0]
        hardware = cracktime.get_hardware(key)
        if hardware.custom and self.app.confirm("Remove hardware", f"Remove '{hardware.label}'?",
                                                parent=self.winfo_toplevel()):
            cracktime.remove_custom_hardware(key)
            self.app.save_custom_hardware()
            self._reload_hardware(select=cracktime.DEFAULT_HARDWARE)
            self.update_results()

    def update_results(self) -> None:
        r = self.report
        hardware, scheme = self._selected()
        e = cracktime.estimate(r.naive_bits if r else 0, r.effective_bits if r else 0, hardware, scheme)
        self.rate_label.configure(text=f"About {cracktime.format_rate(e.rate)} guesses per second "
                                       f"({e.hardware.rate_source(scheme)})")
        self.remove_button.state(["!disabled"] if e.hardware.custom else ["disabled"])
        # A random password has no patterns to exploit, so "smart" guessing is no faster than brute force.
        same = self._has_password() and r.effective_bits >= r.naive_bits - 0.05
        if not self._has_password():
            self.average_label.configure(text="-", style=theme.tone_style("muted", "Stat"))
            for label in self.detail_labels.values():
                label.configure(text="-", style="Muted.TLabel")
            self.note.grid_remove()
            return
        average = e.average
        if cracktime.older_than_universe(e.log10_average):
            average += "  (longer than the age of the universe)"
        self.average_label.configure(text=average, style=theme.tone_style(_time_tone(e.log10_average), "Stat"))
        # Each figure is coloured by its own risk, so a fast "smart attacker" time stands out in red.
        for key, text, log10_secs in (("worst", e.worst_case, e.log10_worst), ("smart", e.smart_average, e.log10_smart),
                                      ("online", e.online_average, e.log10_online)):
            self.detail_labels[key].configure(text=text, style=theme.tone_style(_time_tone(log10_secs), "Bold"))
        if same:
            self.detail_labels["smart"].configure(text="same as brute force (no guessable patterns)")
            self.note.configure(style="Success.TLabel",
                                text="No common words, sequences or other patterns were found, so a smart attacker "
                                     "has no shortcut: they can only brute-force it, and the times are the same.")
            self.note.grid()
        elif r.effective_bits < r.naive_bits - 1:
            self.note.configure(style="Warning.TLabel",
                                text="This password contains guessable patterns, so a smart attacker would crack "
                                     "it much faster than pure brute force.")
            self.note.grid()
        else:
            self.note.grid_remove()

    def on_theme_change(self) -> None:
        self.update_results()


class CrackTimeDialog(Dialog):
    """Average time to brute-force one item's password on typical hardware."""

    def __init__(self, parent, app: "VaultApp", entry: Entry):
        super().__init__(parent, f"Brute-force estimate - {entry.title}")
        self.app = app
        report = entropy.analyze_password(entry.password, entropy.entry_user_inputs(entry))
        b = self.body
        b.columnconfigure(0, weight=1)
        ttk.Label(b, text="How long would it take to crack this password?", style="Title.TLabel").grid(
            row=0, column=0, sticky="w")
        ttk.Label(b, text=_combinations_text(report), style="Muted.TLabel", wraplength=620, justify="left").grid(
            row=1, column=0, sticky="w", pady=(2, 12))
        self.panel = CrackTimePanel(b, app)
        self.panel.grid(row=2, column=0, sticky="ew")
        self.panel.set_report(report)
        ttk.Label(b, text=CRACK_FOOTNOTE, style="Muted.TLabel", wraplength=620, justify="left").grid(
            row=3, column=0, sticky="w", pady=(10, 0))
        self.button_row(4, [("Close", self.cancel)], columnspan=1)


class PasswordCheckerDialog(Dialog):
    """Check any password's strength, entropy and brute-force time - no vault needed, nothing stored."""

    STATS = (("length", "Length"), ("pool", "Character pool"), ("combinations", "Possible passwords"),
             ("charset", "Charset entropy"), ("effective", "Effective entropy"), ("rating", "Rating"))
    VAULT_ROWS = cracktime.VAULT_ROWS

    def __init__(self, parent, app: "VaultApp", initial: str = ""):
        super().__init__(parent, "Password checker", resizable=True)
        self.app = app
        self.report: entropy.StrengthReport | None = None
        self._closing = False
        self._update_job = None
        self._measure_job = None
        b = self.body
        b.columnconfigure(1, weight=1)
        b.rowconfigure(5, weight=1)

        ttk.Label(b, text="Check any password", style="Title.TLabel").grid(row=0, column=0, columnspan=2, sticky="w")
        ttk.Label(b, text="See how strong a password is and how long it would take to brute-force. Nothing you "
                          "type is saved, logged or sent anywhere, and it is cleared when you close this window. "
                          "You don't need a vault to use this.",
                  style="Muted.TLabel", wraplength=680, justify="left").grid(
            row=1, column=0, columnspan=2, sticky="w", pady=(2, 10))
        self.password = tk.StringVar(value=initial)
        self.context = tk.StringVar()
        ttk.Label(b, text="Password").grid(row=2, column=0, sticky="w", padx=(0, 10), pady=4)
        self.field = PasswordField(b, self.password, width=48)
        self.field.grid(row=2, column=1, sticky="ew", pady=4)
        ttk.Label(b, text="Site / username").grid(row=3, column=0, sticky="nw", padx=(0, 10), pady=4)
        context = ttk.Frame(b)
        context.grid(row=3, column=1, sticky="ew", pady=4)
        ttk.Entry(context, textvariable=self.context).pack(fill="x")
        # Always says what the site/username check found, so it never looks like nothing happened.
        self.context_status = ttk.Label(context, text="", style="Muted.TLabel", wraplength=640, justify="left")
        self.context_status.pack(anchor="w")
        self.meter = StrengthMeter(b, width=200)
        self.meter.grid(row=4, column=1, sticky="w", pady=(4, 10))

        notebook = ttk.Notebook(b)
        notebook.grid(row=5, column=0, columnspan=2, sticky="nsew")
        strength = ttk.Frame(notebook, padding=12)
        notebook.add(strength, text="Strength and entropy")
        strength.columnconfigure(1, weight=1)
        self.stats = {}
        for i, (key, label) in enumerate(self.STATS):
            ttk.Label(strength, text=label, style="Muted.TLabel").grid(row=i, column=0, sticky="w", padx=(0, 16), pady=1)
            self.stats[key] = ttk.Label(strength, text="-")
            self.stats[key].grid(row=i, column=1, sticky="w", pady=1)
        self.analysis = ReadOnlyText(strength, height=6, width=76)
        self.analysis.grid(row=len(self.STATS), column=0, columnspan=2, sticky="nsew", pady=(10, 0))
        strength.rowconfigure(len(self.STATS), weight=1)

        vault = ttk.Labelframe(strength, text="If this were your vault's master password", padding=8)
        vault.grid(row=len(self.STATS) + 1, column=0, columnspan=2, sticky="ew", pady=(10, 0))
        self.vault_intro = ttk.Label(vault, text="Measuring how long one guess against a vault takes on this PC...",
                                     style="Muted.TLabel", wraplength=640, justify="left")
        self.vault_intro.grid(row=0, column=0, columnspan=3, sticky="w", pady=(0, 6))
        for col, text in enumerate(("Brute force", "Smart attacker"), start=1):
            ttk.Label(vault, text=text, style="Muted.TLabel").grid(row=1, column=col, sticky="w", padx=(16, 0))
        self.vault_cells = {}
        for row, (key, text) in enumerate(self.VAULT_ROWS, start=2):
            ttk.Label(vault, text=text).grid(row=row, column=0, sticky="w", pady=1)
            for col, model in enumerate(("brute", "smart"), start=1):
                cell = ttk.Label(vault, text="-", style="Muted.TLabel")
                cell.grid(row=row, column=col, sticky="w", padx=(16, 0), pady=1)
                self.vault_cells[(key, model)] = cell

        crack = ttk.Frame(notebook, padding=12)
        notebook.add(crack, text="Brute-force time on typical hardware")
        self.panel = CrackTimePanel(crack, app)
        self.panel.pack(fill="both", expand=True)
        ttk.Label(crack, text=CRACK_FOOTNOTE, style="Muted.TLabel", wraplength=640, justify="left").pack(
            anchor="w", pady=(10, 0))

        self.button_row(6, [("Close", self.cancel)], columnspan=2)
        for var in (self.password, self.context):
            var.trace_add("write", lambda *_: self._schedule())
        self._start_measurement()
        self._update()
        self.after(50, self.field.focus)

    # -- live analysis
    def _schedule(self) -> None:
        if self._closing:
            return
        if self._update_job:
            self.after_cancel(self._update_job)
        self._update_job = self.after(120, self._update)

    def _update(self) -> None:
        self._update_job = None
        password = self.password.get()
        inputs = entropy.user_inputs_for(title=self.context.get())
        # Uncached on purpose: nothing typed here should stay in memory after the window closes.
        self.report = r = entropy.analyze_password_uncached(password, inputs) if password else None
        self.meter.show_report(r)
        if r is None:
            for label in self.stats.values():
                label.configure(text="-", style="TLabel")
            self.analysis.set_text("Type or paste a password above to analyse it.")
        else:
            combinations = cracktime.scientific(r.naive_bits * math.log10(2)) if r.naive_bits else "1"
            values = {
                "length": f"{r.length} characters",
                "pool": f"{r.pool_size} possible characters ({', '.join(r.char_classes) or 'none'})",
                "combinations": f"{r.pool_size}^{r.length} = about {combinations}",
                "charset": f"{r.naive_bits:.1f} bits  (length x log2 of the pool)",
                "effective": (f"{r.effective_bits:.1f} bits  (no guessable patterns - same as charset entropy)"
                              if r.effective_bits >= r.naive_bits - 0.05 else
                              f"{r.effective_bits:.1f} bits  (after spotting guessable patterns)"),
                "rating": r.rating,
            }
            for key, text in values.items():
                self.stats[key].configure(text=text, style=theme.rating_style(r.rating, "Bold")
                                          if key in ("rating", "effective") else "TLabel")
            lines = []
            if r.patterns:
                lines.append("Guessable parts: " + "; ".join(p.describe() for p in r.patterns))
            else:
                lines.append("No common words, sequences or other guessable patterns found.")
            lines += [f"- {w}" for w in r.warnings]
            lines += [f"Tip: {s}" for s in r.suggestions]
            lines.append(f"Estimated crack time: offline (10 billion guesses/s) {r.crack_time_offline}; "
                         f"online (10 guesses/s) {r.crack_time_online}.")
            self.analysis.set_text("\n".join(lines))
        self.panel.set_report(r)
        self._update_vault()
        self._update_context_status(password, inputs)

    def _update_context_status(self, password: str, inputs: tuple[str, ...]) -> None:
        site = self.context.get().strip()
        if not site:
            self.context_status.configure(
                style="Muted.TLabel",
                text="Optional - enter the website (e.g. github.com) and/or your username for it, separated by "
                     "spaces, to check whether the password contains them.")
            return
        # The plain words that get checked (skip the raw text such as "https://www.github.com/login").
        words = sorted({w for w in inputs if w.isalnum()}, key=lambda w: (-len(w), w)) or list(inputs)
        checked = ", ".join(f'"{w}"' for w in words[:6])
        if not words:
            self.context_status.configure(style="Muted.TLabel",
                                          text="Enter at least 3 letters or digits of the site name or username.")
        elif not password:
            self.context_status.configure(style="Muted.TLabel",
                                          text=f"Now type a password above. It will be checked for {checked}.")
        elif hits := entropy.personal_words_in(password, words):
            self.context_status.configure(
                style="Danger.TLabel",
                text=f'Warning: the password contains "{hits[0]}" from the site or username. Attackers targeting '
                     f"this account try those first, so it lowers the strength (see the rating above).")
        else:
            self.context_status.configure(
                style="Success.TLabel",
                text=f"Good: the password doesn't contain the site name or username (checked {checked}).")
    def _start_measurement(self) -> None:
        if cracktime.vault_guess_seconds() is not None:
            return
        thread = threading.Thread(target=cracktime.measure_vault_guess_seconds, daemon=True)
        thread.start()
        self._poll_measurement(thread)

    def _poll_measurement(self, thread: threading.Thread) -> None:
        if thread.is_alive():
            self._measure_job = self.after(100, self._poll_measurement, thread)
            return
        self._measure_job = None
        self._update_vault()

    def _update_vault(self) -> None:
        seconds = cracktime.vault_guess_seconds()
        if seconds is None:
            return
        gpu = cracktime.guesses_per_second(cracktime.DEFAULT_HARDWARE, "argon2id")
        self.vault_intro.configure(
            text=f"Anyone who copies your vault file must run Argon2id ({cracktime.ARGON2_MIB} MiB of memory, "
                 f"{cracktime.ARGON2_PASSES} passes) for every guess. This PC's processor manages "
                 f"{1 / seconds:.1f} guesses per second (measured); an average graphics card about {gpu:.0f} "
                 f"(estimated from its memory bandwidth - see the Argon2id column on the next tab).")
        r = self.report
        if r is None:
            for cell in self.vault_cells.values():
                cell.configure(text="-", style="Muted.TLabel")
            return
        same = r.effective_bits >= r.naive_bits - 0.05
        for key, log10_secs in cracktime.vault_estimate(r.naive_bits, r.effective_bits, seconds).items():
            text = cracktime.format_duration(log10_secs)
            if same and key[1] == "smart":
                text = "same as brute force"
            self.vault_cells[key].configure(text=text, style=theme.tone_style(_time_tone(log10_secs), "Bold"))

    def destroy(self) -> None:
        self._closing = True
        for job in (self._update_job, self._measure_job):
            if job:
                try:
                    self.after_cancel(job)
                except tk.TclError:
                    pass
        try:
            self.password.set("")  # best-effort wipe of what was typed
            self.context.set("")
        except tk.TclError:
            pass
        self.report = None
        super().destroy()


def _decode_text_file(data: bytes) -> str:
    """benchmark.txt may be UTF-8 or (from older PowerShell) UTF-16."""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return data.decode("cp1252", errors="replace")


class BenchmarkDialog(Dialog):
    """Paste `hashcat -b` output to add your own graphics card as an attacker profile."""

    def __init__(self, parent, app: "VaultApp"):
        super().__init__(parent, "Add your own benchmark", resizable=True)
        self.app = app
        self.parsed: cracktime.BenchmarkResult | None = None
        self._name_auto = True
        b = self.body
        b.columnconfigure(1, weight=1)
        b.rowconfigure(5, weight=1)

        ttk.Label(b, text="Measure how fast your graphics card can test passwords", style="Title.TLabel").grid(
            row=0, column=0, columnspan=3, sticky="w")
        if appconfig.IS_WINDOWS:
            get_it = ("1.  Download hashcat from hashcat.net (official site) and extract it - it is a .7z archive, "
                      "so use 7-Zip.\n"
                      "2.  Open the extracted folder, then Shift + right-click inside it and choose "
                      "'Open PowerShell window here' (or 'Open in Terminal').\n")
        else:
            get_it = ("1.  Download hashcat from hashcat.net (official site) and extract it (a .7z archive: "
                      "sudo apt install 7zip, then 7z x hashcat-*.7z). Your graphics card's driver must be installed.\n"
                      "2.  Right-click inside the extracted folder and choose 'Open in Terminal'.\n")
        steps = get_it + ("3.  Run this command. It only measures speed (benchmark mode, nothing is cracked), runs "
                          "your GPU at full load for a few minutes, and writes the results to benchmark.txt:")
        ttk.Label(b, text=steps, justify="left", wraplength=660).grid(
            row=1, column=0, columnspan=3, sticky="w", pady=(6, 6))
        self.command = tk.StringVar(value=cracktime.BENCHMARK_COMMAND)
        ttk.Entry(b, textvariable=self.command, state="readonly", font="LPVMono").grid(
            row=2, column=0, columnspan=2, sticky="ew")
        ttk.Button(b, text="Copy", style="Small.TButton", command=self._copy_command).grid(
            row=2, column=2, sticky="e", padx=(6, 0))
        ttk.Label(b, text="4.  Load benchmark.txt, or paste hashcat's output below:", justify="left").grid(
            row=3, column=0, columnspan=2, sticky="w", pady=(10, 4))
        ttk.Button(b, text="Load benchmark.txt...", command=self._load).grid(
            row=3, column=2, sticky="e", pady=(10, 4))
        self.text = TextArea(b, height=12, width=80, wrap="none", font="LPVMono")
        self.text.grid(row=5, column=0, columnspan=3, sticky="nsew")
        self.text.bind("<<Modified>>", self._on_modified)

        ttk.Label(b, text="Name").grid(row=6, column=0, sticky="w", pady=(10, 0), padx=(0, 10))
        self.name = tk.StringVar(value="My PC")
        name_entry = ttk.Entry(b, textvariable=self.name, width=40)
        name_entry.grid(row=6, column=1, columnspan=2, sticky="w", pady=(10, 0))
        name_entry.bind("<Key>", lambda _e: setattr(self, "_name_auto", False))
        self.preview = ttk.Label(b, text="Waiting for benchmark results...", style="Muted.TLabel",
                                 wraplength=660, justify="left")
        self.preview.grid(row=7, column=0, columnspan=3, sticky="w", pady=(8, 0))
        self.button_row(8, [("Cancel", self.cancel), ("Add hardware", self._save)])
        self.text.focus_set()

    def _copy_command(self) -> None:
        self.app.root.clipboard_clear()
        self.app.root.clipboard_append(self.command.get())
        shell = "PowerShell" if appconfig.IS_WINDOWS else "the terminal"
        self.preview.configure(text=f"Command copied. Paste it into {shell} in the hashcat folder.",
                               style="Success.TLabel")

    def _load(self) -> None:
        path = self.app.ask_open_file(title="Open hashcat benchmark output",
                                      filetypes=[("Text files", "*.txt *.log"), ("All files", "*.*")])
        if not path:
            return
        try:
            with open(path, "rb") as fh:
                data = fh.read(2_000_000)
        except OSError as exc:
            self.app.error("Could not read file", str(exc), parent=self)
            return
        self.text.delete("1.0", "end")
        self.text.insert("1.0", _decode_text_file(data))

    def _on_modified(self, _event=None) -> None:
        if self.text.edit_modified():
            self.text.edit_modified(False)
            self._parse()

    def _parse(self) -> None:
        self.parsed = cracktime.parse_hashcat_benchmark(self.text.get("1.0", "end"))
        p = self.parsed
        if p.device and self._name_auto:
            self.name.set(f"My PC ({p.device})")
        if not p.rates:
            self.preview.configure(style="Warning.TLabel" if self.text.get("1.0", "end").strip() else "Muted.TLabel",
                                   text="No speeds for MD5, SHA-256, PBKDF2-SHA256 or bcrypt found yet. Paste the "
                                        "whole output, including the 'Hash-Mode' and 'Speed.#' lines.")
            return
        found = [f"{s.label}: {cracktime.format_rate(p.rates[s.key])}/s"
                 for s in cracktime.SCHEMES if s.key in p.rates]
        lines = [("Found " + (p.device + " - " if p.device else "")) + "  |  ".join(found)]
        if "pbkdf2" in p.rates or "bcrypt" in p.rates:
            lines.append("PBKDF2 and bcrypt are converted from hashcat's light benchmark settings to the "
                         "600,000 rounds / cost 10 that websites use.")
        lines += list(p.notes)
        self.preview.configure(text="\n".join(lines), style="Success.TLabel")

    def _save(self) -> None:
        self._parse()
        if not self.parsed or not self.parsed.rates:
            self.app.error("No benchmark found", "Paste or load the output of the hashcat benchmark first.",
                           parent=self)
            return
        name = self.name.get().strip() or "My PC"
        self.result = cracktime.make_custom_hardware(name, self.parsed.rates, device=self.parsed.device)
        self.destroy()


# ================================================================== settings
class SettingsDialog(Dialog):
    def __init__(self, parent, app: "VaultApp"):
        super().__init__(parent, "Security settings")
        self.app = app
        s = app.vault.settings
        b = self.body
        self.lock_var = tk.IntVar(value=s.get("auto_lock_minutes", 5))
        self.clip_var = tk.IntVar(value=s.get("clipboard_clear_seconds", 20))
        self.minimize_var = tk.BooleanVar(value=bool(s.get("lock_on_minimize", False)))
        ttk.Label(b, text="Lock automatically after").grid(row=0, column=0, sticky="w", pady=6)
        ttk.Spinbox(b, from_=0, to=240, textvariable=self.lock_var, width=6).grid(row=0, column=1, padx=6)
        ttk.Label(b, text="minutes idle (0 = never)").grid(row=0, column=2, sticky="w")
        ttk.Label(b, text="Clear copied passwords after").grid(row=1, column=0, sticky="w", pady=6)
        ttk.Spinbox(b, from_=5, to=600, textvariable=self.clip_var, width=6).grid(row=1, column=1, padx=6)
        ttk.Label(b, text="seconds").grid(row=1, column=2, sticky="w")
        ttk.Checkbutton(b, text="Lock the vault when the window is minimized", variable=self.minimize_var).grid(
            row=2, column=0, columnspan=3, sticky="w", pady=(6, 0))

        # PIN changes apply at once (they don't wait for Save).
        pin = ttk.Labelframe(b, text="Unlock with a PIN", padding=10)
        pin.grid(row=3, column=0, columnspan=3, sticky="ew", pady=(14, 0))
        pin.columnconfigure(0, weight=1)
        self.pin_status = ttk.Label(pin, text="", style="Muted.TLabel", wraplength=420, justify="left")
        self.pin_status.grid(row=0, column=0, columnspan=3, sticky="w")
        buttons = ttk.Frame(pin)
        buttons.grid(row=1, column=0, sticky="w", pady=(8, 0))
        self.pin_set_button = ttk.Button(buttons, text="Set PIN...", command=self._set_pin)
        self.pin_set_button.pack(side="left")
        self.pin_off_button = ttk.Button(buttons, text="Turn off", command=self._pin_off)
        self.pin_off_button.pack(side="left", padx=(6, 0))
        self._refresh_pin()

        ttk.Label(b, text=f"Vault file: {app.vault.path}", style="Muted.TLabel", wraplength=420).grid(
            row=4, column=0, columnspan=3, sticky="w", pady=(12, 0))
        self.button_row(5, [("Cancel", self.cancel), ("Save", self._save)])

    def _refresh_pin(self) -> None:
        if self.app.pin_enabled:
            self.pin_status.configure(
                style="Success.TLabel",
                text="On. When the vault locks (automatically or with Lock), your PIN unlocks it again while the app "
                     "is open. Starting the app, or 5 wrong PINs, needs the master password.")
            self.pin_set_button.configure(text="Change PIN...")
            self.pin_off_button.state(["!disabled"])
        else:
            self.pin_status.configure(
                style="Muted.TLabel",
                text="Off. Set a 4-6 digit PIN to unlock quickly after the vault locks. The master password is still "
                     "needed when the app starts, and it alone protects the vault file.")
            self.pin_set_button.configure(text="Set PIN...")
            self.pin_off_button.state(["disabled"])

    def _set_pin(self) -> None:
        pin = SetPinDialog(self).show()
        if pin and self.app.unlocked:
            self.app.set_pin(pin)
            self._refresh_pin()

    def _pin_off(self) -> None:
        self.app.disable_pin()
        self._refresh_pin()

    def _save(self) -> None:
        try:
            lock = min(max(int(self.lock_var.get()), 0), 240)
            clip = min(max(int(self.clip_var.get()), 5), 600)
        except (tk.TclError, ValueError):
            self.app.error("Invalid value", "Please enter whole numbers.", parent=self)
            return
        self.result = {"auto_lock_minutes": lock, "clipboard_clear_seconds": clip,
                       "lock_on_minimize": self.minimize_var.get()}
        self.destroy()


class BrowserExtensionDialog(Dialog):
    """Connect the browser extension (Firefox, or Chrome / Edge) to this app, with step-by-step instructions."""

    def __init__(self, parent, app: "VaultApp", browser: str = "firefox"):
        from .. import browser_setup

        self.browser = browser
        self.name = browser_setup.LABELS[browser]  # "Firefox" / "Chrome / Edge / Opera"
        firefox = browser == browser_setup.FIREFOX
        super().__init__(parent, f"{self.name} extension")
        self.app = app
        self.setup = browser_setup
        b = self.body
        wrap = 540
        browsers = "Firefox" if firefox else "Chrome, Edge and Opera"
        ttk.Label(b, text=f"Fill your logins in {browsers}", style="Title.TLabel").grid(row=0, column=0, sticky="w")
        ttk.Label(b, text="The Local Password Vault extension fills logins and 2FA codes on websites and offers to save "
                          "new ones. It talks only to this app on this PC - your vault stays in its one encrypted file "
                          "and nothing is sent anywhere.", style="Muted.TLabel", wraplength=wrap,
                  justify="left").grid(row=1, column=0, sticky="w", pady=(2, 10))

        step1 = ttk.Labelframe(b, text=f"1. Connect {browsers} to this app", padding=10)
        step1.grid(row=2, column=0, sticky="ew")
        self.status = ttk.Label(step1, text="", wraplength=wrap - 20, justify="left")
        self.status.grid(row=0, column=0, columnspan=2, sticky="w")
        buttons = ttk.Frame(step1)
        buttons.grid(row=1, column=0, sticky="w", pady=(8, 0))
        self.connect_button = ttk.Button(buttons, text="Connect", style="Accent.TButton", command=self._connect)
        self.connect_button.pack(side="left")
        self.disconnect_button = ttk.Button(buttons, text="Disconnect", command=self._disconnect)
        self.disconnect_button.pack(side="left", padx=(6, 0))

        step2 = ttk.Labelframe(b, text=f"2. Add the extension to {'Firefox' if firefox else 'your browser'}",
                               padding=10)
        step2.grid(row=3, column=0, sticky="ew", pady=(10, 0))
        if firefox:
            steps = "Drag the signed .xpi file into Firefox and click Add."
        else:
            steps = (
                "  a. Open the extensions page - Chrome: chrome://extensions, Edge: edge://extensions, Opera and "
                "Opera GX: opera://extensions - and turn on Developer mode.\n"
                "  b. Click Load unpacked and choose the 'chrome' folder in the extension folder (button below).\n"
                "  c. Pin the padlock to the toolbar from the Extensions menu (puzzle piece or cube).\n"
                "Keep the folder where it is - the browser loads the extension from there. Edge may remind you at "
                "startup that a developer-mode extension is on; keep it switched on.")
        ttk.Label(step2, wraplength=wrap - 20, justify="left", text=steps).grid(row=0, column=0, sticky="w")
        ttk.Button(step2, text="Open extension folder", command=self._open_folder).grid(row=1, column=0, sticky="w",
                                                                                         pady=(8, 0))

        step3 = ttk.Labelframe(b, text="3. Use it", padding=10)
        step3.grid(row=4, column=0, sticky="ew", pady=(10, 0))
        ttk.Label(step3, wraplength=wrap - 20, justify="left", text=(
            "Click the padlock button in the toolbar and unlock with your master password (or your PIN). On a "
            "login page, pick the account to fill it, or press Ctrl+Shift+L. After you sign in with a new or changed "
            "password, the extension offers to save it. The extension locks with the vault's auto-lock time.")).grid(
            row=0, column=0, sticky="w")
        self.button_row(5, [("Close", self.cancel)], columnspan=1)
        self._refresh()

    def _refresh(self) -> None:
        s = self.setup.status(self.browser)
        browsers = "Firefox" if self.browser == self.setup.FIREFOX else "Chrome, Edge and Opera"
        if not s["can_register"]:
            self.status.configure(style="Warning.TLabel",
                                  text=f"Run the built app ({appconfig.PROGRAM_NAME}) to connect {browsers} (a browser "
                                       "can't start the app when it runs from the source code).")
            self.connect_button.state(["disabled"])
        elif s["registered"] and s["points_here"]:
            self.status.configure(style="Success.TLabel",
                                  text=f"Connected: {browsers} will start this app for the extension.")
            self.connect_button.configure(text="Connect again")
        elif s["registered"]:
            self.status.configure(style="Warning.TLabel",
                                  text=f"Connected to another copy of the app:\n{s['program']}\nClick Connect to use "
                                       "this one instead.")
            self.connect_button.configure(text="Connect")
        else:
            where = ("a small entry for your Windows user" if appconfig.IS_WINDOWS
                     else "a small file to the browser's folder in your home folder")
            self.status.configure(style="Muted.TLabel",
                                  text=f"Not connected yet. This adds {where} so {browsers} can start this app for the "
                                       "extension (no administrator rights needed).")
            self.connect_button.configure(text="Connect")
        self.disconnect_button.state(["!disabled"] if s["registered"] else ["disabled"])

    def _connect(self) -> None:
        try:
            self.setup.install(browser=self.browser)
        except OSError as exc:
            self.app.error(f"{self.name} extension", f"Could not connect:\n{exc}", parent=self)
        self._refresh()

    def _disconnect(self) -> None:
        self.setup.uninstall(browser=self.browser)
        self._refresh()

    def _open_folder(self) -> None:
        folder = self.setup.EXTENSIONS_DIR
        if not folder.is_dir():
            self.app.error(f"{self.name} extension",
                           f"The extension folder wasn't found next to the app:\n{folder}\n\n"
                           f"Keep the 'browser-extension' folder next to {appconfig.PROGRAM_NAME}, or unzip the "
                           "extension's .zip from the release somewhere and load that folder.", parent=self)
            return
        try:
            appconfig.open_path(folder)
        except OSError as exc:
            self.app.error(f"{self.name} extension", f"Couldn't open the folder:\n{folder}\n\n{exc}", parent=self)


class SetPinDialog(Dialog):
    """Choose a 4-6 digit PIN (entered twice)."""

    def __init__(self, parent):
        super().__init__(parent, "Set PIN")
        b = self.body
        digits_only = (self.register(lambda s: s == "" or (s.isascii() and s.isdigit() and len(s) <= pinlock.MAX_DIGITS)),
                       "%P")
        ttk.Label(b, text=f"Choose a PIN of {pinlock.MIN_DIGITS} to {pinlock.MAX_DIGITS} digits.",
                  wraplength=360, justify="left").grid(row=0, column=0, columnspan=2, sticky="w", pady=(0, 10))
        self.pin = tk.StringVar()
        self.confirm = tk.StringVar()
        entries = []
        for i, (text, var) in enumerate((("PIN", self.pin), ("Confirm PIN", self.confirm)), start=1):
            ttk.Label(b, text=text).grid(row=i, column=0, sticky="w", padx=(0, 10), pady=4)
            entry = ttk.Entry(b, textvariable=var, show="•", width=10, font="LPVMonoLarge", validate="key",
                              validatecommand=digits_only)
            entry.grid(row=i, column=1, sticky="w", pady=4)
            entries.append(entry)
        self.status = ttk.Label(b, text="", style="Danger.TLabel", wraplength=360, justify="left")
        self.status.grid(row=3, column=0, columnspan=2, sticky="w", pady=(6, 0))
        self.button_row(4, [("Cancel", self.cancel), ("Set PIN", self._save)], columnspan=2)
        entries[0].bind("<Return>", lambda _e: entries[1].focus_set())
        entries[1].bind("<Return>", lambda _e: self._save())
        self.after(50, entries[0].focus_set)

    def _save(self) -> None:
        problem = pinlock.pin_problem(self.pin.get(), self.confirm.get())
        if problem:
            self.status.configure(text=problem)
            return
        self.result = self.pin.get()
        self.destroy()


class ChangeMasterDialog(Dialog):
    def __init__(self, parent, app: "VaultApp"):
        super().__init__(parent, "Change master password")
        self.app = app
        b = self.body
        self.current = tk.StringVar()
        self.new = tk.StringVar()
        self.confirm = tk.StringVar()
        rows = (("Current master password", self.current), ("New master password", self.new),
                ("Confirm new password", self.confirm))
        for i, (text, var) in enumerate(rows):
            ttk.Label(b, text=text).grid(row=i, column=0, sticky="w", padx=(0, 10), pady=4)
            field = PasswordField(b, var, width=30)
            field.grid(row=i, column=1, sticky="ew", pady=4)
            if i == 0:
                field.focus()
        self.meter = StrengthMeter(b, width=140)
        self.meter.grid(row=3, column=1, sticky="w")
        self.new.trace_add("write", lambda *_: self.meter.show_password(self.new.get()))
        self.status = ttk.Label(b, text="", style="Danger.TLabel", wraplength=420)
        self.status.grid(row=4, column=0, columnspan=2, sticky="w", pady=(6, 0))
        self.button_row(5, [("Cancel", self.cancel), ("Change password", self._ok)], columnspan=2)

    def _ok(self) -> None:
        problem = master_password_problem(self.new.get(), self.confirm.get())
        if problem:
            self.status.configure(text=problem)
            return
        self.result = (self.current.get(), self.new.get())
        self.destroy()


class PasswordHistoryDialog(Dialog):
    def __init__(self, parent, app: "VaultApp", entry: Entry):
        super().__init__(parent, f"Password history - {entry.title}")
        self.app = app
        self.history = entry.password_history
        b = self.body
        ttk.Label(b, text="Previous passwords (newest first)").grid(row=0, column=0, sticky="w")
        self.listbox = ThemedListbox(b, height=min(10, max(3, len(self.history))), width=56, font="LPVMono")
        self.listbox.grid(row=1, column=0, sticky="nsew", pady=6)
        self.shown = tk.BooleanVar(value=False)
        ttk.Checkbutton(b, text="Show passwords", variable=self.shown, command=self._fill).grid(row=2, column=0, sticky="w")
        self.button_row(3, [("Copy selected", self._copy), ("Close", self.cancel)], columnspan=1, primary=None)
        self._fill()

    def _fill(self) -> None:
        self.listbox.delete(0, "end")
        for item in self.history:
            secret = item.get("password", "") if self.shown.get() else MASK * 10
            self.listbox.insert("end", f"{fmt_time(item.get('retired'), with_time=True)}   {secret}")

    def _copy(self) -> None:
        sel = self.listbox.curselection()
        if sel:
            self.app.copy_secret(self.history[sel[0]].get("password", ""))


# ================================================================ appearance
class ThemeThumbnail(tk.Canvas):
    """A tiny picture of a theme: window, list and accent colours."""

    def __init__(self, master, key: str):
        super().__init__(master, width=40, height=26, highlightthickness=0, bd=0)
        self.key = key
        self.on_theme_change()

    def on_theme_change(self) -> None:
        self.configure(background=theme.palette().bg)
        self.delete("all")
        if self.key == "system":
            halves = [(theme.PALETTES["light"], 0, 20), (theme.PALETTES["dark"], 20, 40)]
        else:
            halves = [(theme.PALETTES[self.key], 0, 40)]
        for p, x0, x1 in halves:
            self.create_rectangle(x0, 0, x1, 26, fill=p.bg, outline="")
            self.create_rectangle(x0 + 4, 7, x1 - 3, 22, fill=p.field, outline="")
            self.create_rectangle(x0 + 4, 2, min(x1 - 3, x0 + 18), 5, fill=p.accent, outline="")
        self.create_rectangle(0, 0, 39, 25, outline=theme.palette().border)


class AppearanceDialog(Dialog):
    """Theme, accent colour, fonts and list options - previewed live, saved on OK."""

    def __init__(self, parent, app: "VaultApp"):
        super().__init__(parent, "Appearance")
        self.app = app
        self.original = app.appearance.copy()
        self._accent = self.original.accent
        self._finished = False
        root = app.root
        root.configure(cursor="watch")
        root.update_idletasks()
        families = theme.font_families(root)
        mono_families = theme.monospace_families(root)  # ~1 s the first time
        root.configure(cursor="")
        ui_family, mono_family = theme.resolved_fonts(root, self.original)
        a = self.original
        b = self.body
        b.columnconfigure(0, weight=1)

        # ---- theme + accent
        box = ttk.Labelframe(b, text="Theme", padding=10)
        box.grid(row=0, column=0, sticky="ew")
        self.theme_var = tk.StringVar(value=a.theme)
        for i, (key, label) in enumerate(theme.THEME_CHOICES.items()):
            cell = ttk.Frame(box)
            cell.grid(row=i // 3, column=i % 3, sticky="w", padx=(0, 22), pady=4)
            ThemeThumbnail(cell, key).pack(side="left")
            ttk.Radiobutton(cell, text=label, value=key, variable=self.theme_var,
                            command=self._changed).pack(side="left", padx=(8, 0))
        self._background = self.original.background
        colours = ttk.Frame(box)
        colours.grid(row=2, column=0, columnspan=3, sticky="w", pady=(12, 0))
        rows = (("Accent colour", theme.ACCENT_PRESETS, self._pick_accent, self._custom_accent),
                ("Background", theme.BACKGROUND_PRESETS, self._pick_background, self._custom_background))
        self.swatch_rows = []
        for row, (label, presets, pick, custom) in enumerate(rows):
            ttk.Label(colours, text=label).grid(row=row, column=0, sticky="w", padx=(0, 10), pady=3)
            swatches = ColorSwatches(colours, list(presets), pick)
            swatches.grid(row=row, column=1, sticky="w", pady=3)
            ttk.Button(colours, text="Custom...", command=custom).grid(row=row, column=2, padx=(6, 0), pady=3)
            ttk.Button(colours, text="Theme default", command=lambda p=pick: p("")).grid(
                row=row, column=3, padx=(4, 0), pady=3)
            self.swatch_rows.append(swatches)
        self.swatches, self.bg_swatches = self.swatch_rows
        self.swatches.select(self._accent or None)
        self.bg_swatches.select(self._background or None)
        ttk.Label(colours, text="With a custom background, panels, fields and text colours adjust automatically "
                                "to stay readable.", style="Muted.TLabel").grid(
            row=2, column=0, columnspan=4, sticky="w", pady=(2, 0))

        # ---- fonts
        text = ttk.Labelframe(b, text="Text", padding=10)
        text.grid(row=1, column=0, sticky="ew", pady=(10, 0))
        text.columnconfigure(1, weight=1)
        self.ui_font = tk.StringVar(value=ui_family)
        self.ui_size = tk.StringVar(value=str(a.ui_size))
        self.mono_font = tk.StringVar(value=mono_family)
        self.mono_size = tk.StringVar(value=str(a.mono_size))
        for row, (label, family_var, size_var, values) in enumerate((
                ("Interface font", self.ui_font, self.ui_size, families),
                ("Password font", self.mono_font, self.mono_size, mono_families))):
            ttk.Label(text, text=label).grid(row=row, column=0, sticky="w", padx=(0, 10), pady=4)
            combo = ttk.Combobox(text, textvariable=family_var, values=values, width=32, height=16)
            combo.grid(row=row, column=1, sticky="ew", pady=4)
            ttk.Label(text, text="Size").grid(row=row, column=2, padx=(12, 4))
            spin = ttk.Spinbox(text, from_=theme.MIN_FONT_SIZE, to=theme.MAX_FONT_SIZE, textvariable=size_var,
                               width=4, command=self._changed)
            spin.grid(row=row, column=3)
            for widget in (combo, spin):
                widget.bind("<<ComboboxSelected>>", self._changed)
                widget.bind("<Return>", self._changed)
                widget.bind("<FocusOut>", self._changed)
        ttk.Label(text, text="Preview: The quick brown fox jumps over the lazy dog.").grid(
            row=2, column=0, columnspan=4, sticky="w", pady=(8, 0))
        ttk.Label(text, text="Passwords: Il1| O0o  K7#p@Ss-w0rD!", style="Mono.TLabel").grid(
            row=3, column=0, columnspan=4, sticky="w")
        ttk.Label(text, text="Tip: Ctrl + and Ctrl - change the text size from the main window.",
                  style="Muted.TLabel").grid(row=4, column=0, columnspan=4, sticky="w", pady=(6, 0))

        # ---- item list
        lst = ttk.Labelframe(b, text="Item list", padding=10)
        lst.grid(row=2, column=0, sticky="ew", pady=(10, 0))
        ttk.Label(lst, text="Row spacing").grid(row=0, column=0, sticky="w", padx=(0, 10), pady=4)
        self.density = tk.StringVar(value=a.density)
        for i, (key, label) in enumerate(theme.DENSITY_LABELS.items()):
            ttk.Radiobutton(lst, text=label, value=key, variable=self.density, command=self._changed).grid(
                row=0, column=1 + i, sticky="w", padx=(0, 14))
        ttk.Label(lst, text="Columns").grid(row=1, column=0, sticky="w", padx=(0, 10), pady=4)
        self.columns = {c: tk.BooleanVar(value=c in a.columns) for c in theme.OPTIONAL_COLUMNS}
        for i, (key, var) in enumerate(self.columns.items()):
            ttk.Checkbutton(lst, text=theme.COLUMN_LABELS[key], variable=var, command=self._changed).grid(
                row=1, column=1 + i, sticky="w", padx=(0, 14))
        self.highlight = tk.BooleanVar(value=a.highlight_weak)
        self.striped = tk.BooleanVar(value=a.striped_rows)
        ttk.Checkbutton(lst, text="Show weak passwords in colour", variable=self.highlight,
                        command=self._changed).grid(row=2, column=1, columnspan=2, sticky="w", pady=(4, 0))
        ttk.Checkbutton(lst, text="Striped rows", variable=self.striped, command=self._changed).grid(
            row=2, column=3, columnspan=2, sticky="w", pady=(4, 0))

        footer = ttk.Frame(b)
        footer.grid(row=3, column=0, sticky="ew", pady=(14, 0))
        ttk.Button(footer, text="Reset to defaults", command=self._reset).pack(side="left")
        ttk.Button(footer, text="OK", style="Accent.TButton", command=self._ok).pack(side="right")
        ttk.Button(footer, text="Cancel", command=self.cancel).pack(side="right", padx=6)

    # -- state
    def _size(self, var: tk.StringVar, fallback: int) -> int:
        try:
            return min(max(int(var.get()), theme.MIN_FONT_SIZE), theme.MAX_FONT_SIZE)
        except ValueError:
            return fallback

    def _family(self, var: tk.StringVar, default: str, previous: str) -> str:
        value = var.get().strip()
        match = next((f for f in theme.font_families(self.app.root) if f.lower() == value.lower()), None)
        if match is None:
            return previous  # not an installed font: keep what we had
        return "" if match == default else match

    def collect(self) -> theme.Appearance:
        root = self.app.root
        current = self.app.appearance
        return theme.Appearance.from_dict({
            "theme": self.theme_var.get(),
            "accent": self._accent,
            "background": self._background,
            "ui_font": self._family(self.ui_font, theme.default_ui_family(root), current.ui_font),
            "ui_size": self._size(self.ui_size, current.ui_size),
            "mono_font": self._family(self.mono_font, theme.default_mono_family(root), current.mono_font),
            "mono_size": self._size(self.mono_size, current.mono_size),
            "density": self.density.get(),
            "columns": [c for c, var in self.columns.items() if var.get()],
            "highlight_weak": self.highlight.get(),
            "striped_rows": self.striped.get(),
        })

    def _changed(self, _event=None) -> None:
        new = self.collect()
        if new != self.app.appearance:
            self.app.apply_appearance(new, persist=False)

    def _pick_accent(self, color: str) -> None:
        self._accent = color
        self.swatches.select(color or None)
        self._changed()

    def _custom_accent(self) -> None:
        color = self.app.ask_color(self._accent or theme.palette().accent, parent=self)
        if color:
            self._pick_accent(color.lower())

    def _pick_background(self, color: str) -> None:
        self._background = color
        self.bg_swatches.select(color or None)
        self._changed()

    def _custom_background(self) -> None:
        color = self.app.ask_color(self._background or theme.palette().bg, parent=self, title="Background colour")
        if color:
            self._pick_background(color.lower())

    def _reset(self) -> None:
        d = theme.Appearance()
        root = self.app.root
        self.theme_var.set(d.theme)
        self._accent = ""
        self.swatches.select(None)
        self._background = ""
        self.bg_swatches.select(None)
        self.ui_font.set(theme.default_ui_family(root))
        self.ui_size.set(str(d.ui_size))
        self.mono_font.set(theme.default_mono_family(root))
        self.mono_size.set(str(d.mono_size))
        self.density.set(d.density)
        for c, var in self.columns.items():
            var.set(c in d.columns)
        self.highlight.set(d.highlight_weak)
        self.striped.set(d.striped_rows)
        self._changed()

    def _ok(self) -> None:
        self.result = self.collect()
        self._finished = True
        self.app.apply_appearance(self.result, persist=True)
        self.destroy()

    def destroy(self) -> None:
        # Closed without OK (Cancel, Esc, the X, or auto-lock): undo the live preview.
        if not self._finished:
            self._finished = True
            try:
                self.app.apply_appearance(self.original, persist=False)
            except tk.TclError:
                pass
        super().destroy()
