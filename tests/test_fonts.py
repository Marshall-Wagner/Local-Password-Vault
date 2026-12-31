"""Every widget in every window uses the chosen interface font or the chosen password font."""

import tempfile
import tkinter as tk
import unittest
from pathlib import Path
from tkinter import font as tkfont
from tkinter import ttk
from unittest import mock

from pwvault import appconfig
from pwvault.importers import ImportResult
from pwvault.models import CustomField, Entry
from pwvault.storage import Vault
from tests.tk_cleanup import destroy_root

FAST_KDF = {"memory_cost": 1024, "iterations": 1, "lanes": 1}


def _family(widget: tk.Misc, spec) -> str:
    spec = str(spec)
    try:
        return tkfont.nametofont(spec, root=widget).actual("family")  # a named font such as TkDefaultFont
    except tk.TclError:
        return tkfont.Font(root=widget, font=spec).actual("family")


def _fonts_of(widget: tk.Misc) -> list[tuple[str, str]]:
    """(what, family) for the fonts a widget actually draws with."""
    style = ttk.Style(widget)
    out = []
    try:
        own = str(widget.cget("font"))
    except tk.TclError:
        own = ""
    cls = widget.winfo_class()
    if own:
        out.append((cls, _family(widget, own)))
    elif isinstance(widget, ttk.Widget):
        name = str(widget.cget("style")) if "style" in widget.keys() else ""
        spec = style.lookup(name or cls, "font") or style.lookup(cls, "font") or style.lookup(".", "font")
        out.append((f"{cls} ({name or cls})", _family(widget, spec)))
    if cls == "Treeview":
        out.append(("Treeview heading", _family(widget, style.lookup("Treeview.Heading", "font"))))
        for tag in ("current", "section"):
            tag_font = widget.tag_configure(tag, "font")
            if tag_font:
                out.append((f"Treeview tag {tag}", _family(widget, tag_font)))
    if cls == "TNotebook":
        out.append(("Notebook tab", _family(widget, style.lookup("TNotebook.Tab", "font") or style.lookup(".", "font"))))
    if cls == "TCombobox":
        try:
            popdown = widget.tk.call("ttk::combobox::PopdownWindow", widget)
            out.append(("Combobox list", _family(widget, widget.tk.call(f"{popdown}.f.l", "cget", "-font"))))
        except tk.TclError:
            pass
    return out


def _walk(widget: tk.Misc):
    yield widget
    for child in widget.winfo_children():
        yield from _walk(child)


class FontConsistencyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        patcher = mock.patch.object(appconfig, "CONFIG_PATH", Path(self.tmp.name) / "config.json")
        patcher.start()
        self.addCleanup(patcher.stop)
        from pwvault.gui.app import VaultApp

        self.root = tk.Tk()
        self.root.withdraw()
        self.app = VaultApp(self.root, Path(self.tmp.name) / "v.lpv")

    def tearDown(self):
        destroy_root(self.root)
        self.tmp.cleanup()

    def _open_everything(self):
        from pwvault.gui import dialogs

        vault = Vault.create(self.app.vault_path, "a long test master password", kdf_params=FAST_KDF)
        entry = Entry(title="Example", username="me", password="Summer2019!", urls=["https://example.com"],
                      notes="a note", totp="otpauth://x", custom_fields=[CustomField("PIN", "1234", True)])
        entry.set_password("newer-Pa55word")  # gives it a password history
        vault.add_entry(entry)
        self.app.on_unlocked(vault)
        main = self.app._frame
        main.tree.selection_set(entry.id)
        main._on_select()
        app, root = self.app, self.root
        windows = [
            dialogs.EntryDialog(main, app, entry, vault.folders()),
            dialogs.GeneratorDialog(main, app),
            dialogs.CrackTimeDialog(main, app, entry),
            dialogs.PasswordCheckerDialog(root, app, "Summer2019!"),
            dialogs.AppearanceDialog(root, app),
            dialogs.SettingsDialog(main, app),
            dialogs.ChangeMasterDialog(main, app),
            dialogs.PasswordHistoryDialog(main, app, entry),
            dialogs.BenchmarkDialog(main, app),
            dialogs.ImportPreviewDialog(main, ImportResult(entries=[entry], warnings=["w"], sources=["s"]), 0, "x.zip"),
            dialogs.CustomFieldDialog(main, None),
            dialogs.SecretPrompt(root, "Title", "Prompt"),
            dialogs.SecurityReportWindow(main, app, on_edit=lambda _id: None),
            dialogs.ExportDialog(main, app),
            dialogs.ExportPassphraseDialog(main, app, "bitwarden"),
            dialogs.ExportPassphraseDialog(main, app, "proton"),
            dialogs.BrowserExtensionDialog(main, app, "firefox"),
            dialogs.BrowserExtensionDialog(main, app, "chromium"),
        ]
        return windows

    def _check_all(self, expected_ui: str, expected_mono: str) -> None:
        found = {}
        for widget in _walk(self.root):
            for what, family in _fonts_of(widget):
                found.setdefault(family, []).append(f"{widget} {what}")
        self.assertEqual(set(found) - {expected_ui, expected_mono}, set(),
                         {f: places[:5] for f, places in found.items() if f not in (expected_ui, expected_mono)})
        self.assertIn(expected_ui, found)
        self.assertIn(expected_mono, found)

    def test_every_window_uses_the_two_chosen_fonts(self):
        from pwvault.gui import theme

        self._open_everything()
        ui, mono = theme.resolved_fonts(self.root, self.app.appearance)
        self._check_all(ui, mono)
        # Switching fonts updates every widget in every open window.
        families = set(theme.font_families(self.root))
        # Windows' fonts, then Linux's (DejaVu comes with Ubuntu and most other Linux systems).
        new_ui = next(f for f in ("Arial", "Tahoma", "Verdana", "DejaVu Sans", "Liberation Sans", "Noto Sans",
                                  "DejaVu Serif") if f in families and f != ui)
        new_mono = next(f for f in ("Courier New", "Lucida Console", "Consolas", "DejaVu Sans Mono",
                                    "Liberation Mono", "Noto Sans Mono", "Ubuntu Mono") if f in families and f != mono)
        changed = self.app.appearance.copy()
        changed.ui_font, changed.mono_font = new_ui, new_mono
        self.app.apply_appearance(changed, persist=False)
        self._check_all(new_ui, new_mono)


if __name__ == "__main__":
    unittest.main()
