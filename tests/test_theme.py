import tkinter as tk
import unittest
from tkinter import font as tkfont
from tkinter import ttk
from unittest import mock

from pwvault.gui import theme
from pwvault.gui.widgets import ReadOnlyText, StrengthMeter, TextArea
from tests.tk_cleanup import destroy_root


class ColourMathTests(unittest.TestCase):
    def test_mix_and_contrast(self):
        self.assertEqual(theme.mix("#000000", "#ffffff", 0.5), "#808080")
        self.assertEqual(theme.mix("#123456", "#abcdef", 0), "#123456")
        self.assertAlmostEqual(theme.contrast("#000000", "#ffffff"), 21.0, places=1)
        self.assertEqual(theme.readable_on("#ffd600"), "#111111")
        self.assertEqual(theme.readable_on("#1e3a8a"), "#ffffff")

    def test_palettes_are_readable(self):
        """Every theme keeps text, secondary text and rating colours legible (WCAG)."""
        for p in theme.PALETTES.values():
            p = p.with_accent()
            for surface in (p.bg, p.field, p.surface):
                self.assertGreaterEqual(theme.contrast(p.text, surface), 7, (p.key, "text", surface))
                self.assertGreaterEqual(theme.contrast(p.muted, surface), 4.5, (p.key, "muted", surface))
                for tone in ("danger", "warning", "fair", "success", "strong"):
                    self.assertGreaterEqual(theme.contrast(getattr(p, tone), surface), 4.5, (p.key, tone, surface))
            self.assertGreaterEqual(theme.contrast(p.select_fg, p.select_bg), 4.5, (p.key, "selection"))
            self.assertGreaterEqual(theme.contrast(p.accent_text, p.accent), 4.5, (p.key, "accent button"))

    def test_custom_backgrounds_stay_readable(self):
        """Any background - presets, saturated hues, awkward mid-greys - keeps every colour readable."""
        backgrounds = [c for _name, c in theme.BACKGROUND_PRESETS]
        backgrounds += ["#%02x%02x%02x" % (r, g, b) for r in (0, 64, 128, 191, 255)
                        for g in (0, 128, 255) for b in (0, 128, 255)]
        backgrounds += ["#747474", "#777777", "#808080", "#959595", "#2e1065", "#7c3aed"]
        for base in theme.PALETTES.values():
            for bg in backgrounds:
                p = theme.with_background(base, bg).with_accent()
                where = (base.key, bg)
                self.assertEqual(p.bg, bg)
                best = max(theme.contrast("#ffffff", bg), theme.contrast("#000000", bg))
                self.assertGreaterEqual(theme.contrast(p.text, bg), min(7, best) - 0.01, where)
                for surface in (p.bg, p.field, p.surface, p.button, p.hover):
                    self.assertGreaterEqual(theme.contrast(p.text, surface), 4.5, (where, "text", surface))
                for surface in (p.bg, p.field, p.surface):
                    self.assertGreaterEqual(theme.contrast(p.muted, surface), 4.5, (where, "muted"))
                    for tone in ("danger", "warning", "fair", "success", "strong"):
                        self.assertGreaterEqual(theme.contrast(getattr(p, tone), surface), 4.5, (where, tone))
                self.assertGreaterEqual(theme.contrast(p.select_fg, p.select_bg), 4.5, (where, "selection"))
                self.assertGreaterEqual(theme.contrast(p.accent_text, p.accent), 3.0, (where, "accent"))

    def test_background_setting(self):
        purple = dict(theme.BACKGROUND_PRESETS)["Purple"]
        a = theme.Appearance.from_dict({"theme": "light", "background": purple.upper()})
        self.assertEqual(a.background, purple)
        p = theme.resolve_palette(a)
        self.assertEqual(p.bg, purple)
        self.assertTrue(p.dark)  # a dark background makes a dark palette, even on the Light theme
        self.assertEqual(theme.resolve_palette(theme.Appearance(theme="dark", background="#f5efe3")).dark, False)
        self.assertEqual(theme.Appearance.from_dict({"background": "purple"}).background, "")  # invalid ignored

    def test_custom_accent_keeps_contrast(self):
        for _name, color in theme.ACCENT_PRESETS:
            for p in theme.PALETTES.values():
                q = p.with_accent(color)
                self.assertEqual(q.accent, color)
                self.assertGreaterEqual(theme.contrast(q.accent_text, q.accent), 3.0, (p.key, color))
                self.assertGreaterEqual(theme.contrast(q.select_fg, q.select_bg), 4.5, (p.key, color))


class AppearanceTests(unittest.TestCase):
    def test_round_trip(self):
        a = theme.Appearance(theme="midnight", accent="#db2777", ui_font="Arial", ui_size=12,
                             density="compact", columns=["strength"], striped_rows=True)
        self.assertEqual(theme.Appearance.from_dict(a.to_dict()), a)

    def test_invalid_values_ignored(self):
        a = theme.Appearance.from_dict({
            "theme": "neon", "accent": "red", "ui_size": 99, "mono_size": "big", "density": "huge",
            "columns": ["title", "strength", "bogus"], "highlight_weak": "yes", "ui_font": 5})
        self.assertEqual(a.theme, theme.DEFAULT_THEME)
        self.assertEqual(theme.Appearance().theme, "midnight")
        self.assertEqual(a.accent, "")
        self.assertEqual(a.ui_size, theme.MAX_FONT_SIZE)
        self.assertEqual(a.mono_size, theme.DEFAULT_MONO_SIZE)
        self.assertEqual(a.density, "normal")
        self.assertEqual(a.columns, ["strength"])
        self.assertTrue(a.highlight_weak)
        self.assertEqual(theme.Appearance.from_dict(None), theme.Appearance())

    def test_system_theme_resolves_to_light_or_dark(self):
        self.assertIn(theme.resolve_palette(theme.Appearance(theme="system")).key, ("light", "dark"))
        self.assertEqual(theme.resolve_palette(theme.Appearance(theme="sepia", accent="#16a34a")).accent, "#16a34a")


class LinuxDarkModeTests(unittest.TestCase):
    def test_reading_the_answers(self):
        answer = theme.linux_dark_answer
        self.assertIs(answer("portal", "(<<uint32 1>>,)\n"), True)  # the desktop portal: prefer dark
        self.assertIs(answer("portal", "(<<uint32 2>>,)"), False)  # prefer light
        self.assertIsNone(answer("portal", "(<<uint32 0>>,)"))  # no preference: ask the desktop itself
        self.assertIsNone(answer("portal", "Error: GDBus.Error:org.freedesktop.portal.Error.NotFound"))
        self.assertIs(answer("gnome", "'prefer-dark'\n"), True)
        self.assertIs(answer("gnome", "'prefer-light'"), False)
        self.assertIsNone(answer("gnome", "'default'"))  # GNOME's "no preference": the theme name decides
        self.assertIs(answer("gtk-theme", "'Yaru-dark'"), True)
        self.assertIs(answer("gtk-theme", "'Mint-Y-Dark-Aqua'"), True)
        self.assertIs(answer("gtk-theme", "'Adwaita'"), False)
        self.assertIsNone(answer("gtk-theme", ""))

    def test_each_desktop_is_asked_in_its_own_terms(self):
        def schemas(desktop):
            return [cmd[2] if cmd[0] == "gsettings" else "portal" for cmd, _kind in theme.linux_dark_queries(desktop)]

        gnome = ["portal", "org.gnome.desktop.interface", "org.gnome.desktop.interface"]
        self.assertEqual(schemas("ubuntu:GNOME"), gnome)
        self.assertEqual(schemas("Hyprland"), gnome)
        self.assertEqual(schemas("X-Cinnamon"), ["portal", "org.cinnamon.desktop.interface", *gnome[1:]])
        self.assertEqual(schemas("MATE"), ["portal", "org.mate.interface", *gnome[1:]])

    def test_the_first_answer_wins(self):
        def run(command, **_kw):  # the portal has no preference; Cinnamon's theme is a dark one
            if command[0] == "gsettings":
                out = {"org.cinnamon.desktop.interface": "'Mint-Y-Dark'"}.get(command[2], "'default'")
            else:
                out = "(<<uint32 0>>,)"
            return mock.Mock(returncode=0, stdout=out)

        with mock.patch("shutil.which", return_value="/usr/bin/x"), mock.patch("subprocess.run", run), \
                mock.patch.dict("os.environ", {"XDG_CURRENT_DESKTOP": "X-Cinnamon"}):
            self.assertTrue(theme._linux_prefers_dark())
        with mock.patch("shutil.which", return_value=None):
            self.assertFalse(theme._linux_prefers_dark())  # nothing to ask: light


class ApplyTests(unittest.TestCase):
    """Apply every theme to a real Tk window with one of each widget type."""

    @classmethod
    def setUpClass(cls):
        cls.root = tk.Tk()
        cls.root.withdraw()

    @classmethod
    def tearDownClass(cls):
        destroy_root(cls.root)

    def test_apply_all_themes_live(self):
        root = self.root
        frame = ttk.Frame(root)
        frame.pack()
        text = TextArea(frame)
        readonly = ReadOnlyText(frame)
        listbox = tk.Listbox(frame)
        menu = tk.Menu(frame, tearoff=False)
        combo = ttk.Combobox(frame, values=["a", "b"])
        meter = StrengthMeter(frame)
        meter.show_password("password1")
        tree = ttk.Treeview(frame)
        for key in [*theme.THEME_CHOICES, "light"]:
            for density in theme.DENSITY_PADDING:
                a = theme.Appearance(theme=key, accent="#7c3aed", ui_size=11, mono_size=13, density=density)
                p = theme.apply(root, a)
                self.assertEqual(theme.palette(), p)
                self.assertEqual(str(text.cget("background")), p.field)
                self.assertEqual(str(readonly.cget("background")), p.surface)
                self.assertEqual(str(menu.cget("background")), p.surface)
                self.assertEqual(str(root.cget("background")), p.bg)
                self.assertEqual(meter.canvas.itemcget(meter._bar, "fill"), theme.rating_color("Very Weak"))
                self.assertEqual(ttk.Style(root).lookup("Treeview", "background"), p.field)
                linespace = tkfont.nametofont("TkDefaultFont", root=root).metrics("linespace")
                self.assertEqual(int(ttk.Style(root).lookup("Treeview", "rowheight")),
                                 linespace + theme.DENSITY_PADDING[density])
        self.assertEqual(tkfont.nametofont("TkDefaultFont", root=root).actual("size"), 11)
        self.assertEqual(tkfont.nametofont("LPVMono", root=root).actual("size"), 13)
        self.assertEqual(ttk.Style(root).theme_use(), "clam")
        frame.destroy()
        del listbox, combo, tree

    def test_missing_font_falls_back(self):
        a = theme.Appearance(ui_font="Definitely Not Installed Font", mono_font="Nope Mono")
        ui, mono = theme.resolved_fonts(self.root, a)
        self.assertEqual(ui, theme.default_ui_family(self.root))
        self.assertEqual(mono, theme.default_mono_family(self.root))
        theme.apply(self.root, a)
        self.assertEqual(tkfont.nametofont("TkDefaultFont", root=self.root).actual("family"), ui)

    def test_default_fonts(self):
        families = set(theme.font_families(self.root))
        expected_ui = next((f for f in theme.PREFERRED_UI_FONTS if f in families), None)
        if expected_ui:  # Segoe UI Variable Text on Windows 11
            self.assertEqual(theme.default_ui_family(self.root), expected_ui)
        expected_mono = next((f for f in theme.PREFERRED_MONO_FONTS if f in families), None)
        if expected_mono:  # Cascadia Mono, else Consolas
            self.assertEqual(theme.default_mono_family(self.root), expected_mono)
        self.assertNotIn("Cascadia Code", theme.PREFERRED_MONO_FONTS)  # ligatures merge characters
        theme.apply(self.root, theme.Appearance())
        self.assertEqual(tkfont.nametofont("TkDefaultFont", root=self.root).actual("size"), 10)
        self.assertEqual(tkfont.nametofont("LPVMono", root=self.root).actual("size"), 11)
        if expected_ui:
            self.assertEqual(tkfont.nametofont("TkDefaultFont", root=self.root).actual("family"), expected_ui)

    def test_monospace_detection(self):
        mono = theme.monospace_families(self.root)
        self.assertIn(theme.default_mono_family(self.root), mono)
        self.assertNotIn(theme.default_ui_family(self.root), mono)


if __name__ == "__main__":
    unittest.main()
