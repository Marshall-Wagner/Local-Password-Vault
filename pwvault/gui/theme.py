"""Appearance: colour themes, accent colour, fonts, list density and columns.

Everything visual comes from here, and changes apply live to every open window:

* ttk widgets are styled through Tk's "clam" engine, which can be fully
  recoloured (the native "vista" look can't be).
* Classic Tk widgets (Text, Listbox, Canvas, Menu, windows) are recoloured
  directly by walking the widget tree. A widget with an ``on_theme_change()``
  method is called so it can redraw itself.
* On Windows the title bar is switched to dark mode and, on Windows 11,
  tinted to match the theme.
* Fonts are Tk *named fonts*, so changing a family or size updates every
  widget that uses them.
"""

from __future__ import annotations

import re
import sys
import tkinter as tk
from dataclasses import asdict, dataclass, field, replace
from tkinter import font as tkfont
from tkinter import ttk


# ===================================================================== colours
def _rgb(color: str) -> tuple[int, int, int]:
    color = color.lstrip("#")
    return int(color[0:2], 16), int(color[2:4], 16), int(color[4:6], 16)


def _hex(rgb) -> str:
    return "#%02x%02x%02x" % tuple(max(0, min(255, round(c))) for c in rgb)


def mix(a: str, b: str, t: float) -> str:
    """Blend colour ``a`` toward ``b`` (t=0 gives a, t=1 gives b)."""
    return _hex(x + (y - x) * t for x, y in zip(_rgb(a), _rgb(b)))


def luminance(color: str) -> float:
    def channel(c: int) -> float:
        c /= 255
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4

    r, g, b = (channel(c) for c in _rgb(color))
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def contrast(a: str, b: str) -> float:
    """WCAG contrast ratio (1-21). 4.5+ is comfortable for normal text."""
    high, low = sorted((luminance(a), luminance(b)), reverse=True)
    return (high + 0.05) / (low + 0.05)


def readable_on(background: str) -> str:
    return "#ffffff" if contrast("#ffffff", background) >= contrast("#111111", background) else "#111111"


def valid_color(value: object) -> bool:
    return isinstance(value, str) and re.fullmatch(r"#[0-9a-fA-F]{6}", value) is not None


@dataclass(frozen=True)
class Palette:
    key: str
    label: str
    dark: bool
    bg: str  # window background
    surface: str  # headings, read-only text, menus
    field: str  # entries and lists
    text: str
    muted: str
    border: str
    button: str
    hover: str
    pressed: str
    trough: str  # scrollbar/meter background
    accent: str
    danger: str  # Very Weak
    warning: str  # Weak
    fair: str  # Fair
    success: str  # Strong
    strong: str  # Very Strong
    select_strength: float = 0.3  # how strongly the accent tints selected rows
    # Derived from the accent by with_accent():
    accent_text: str = ""
    accent_hover: str = ""
    select_bg: str = ""
    select_fg: str = ""

    def with_accent(self, accent: str | None = None) -> "Palette":
        accent = accent if valid_color(accent) else self.accent
        if self.select_strength >= 1:
            select_bg, select_fg = accent, readable_on(accent)
        else:
            # Tint selected rows with the accent, but never so much that their text gets hard to read.
            strength = self.select_strength
            select_bg = mix(self.field, accent, strength)
            while contrast(self.text, select_bg) < 4.5 and strength > 0:
                strength = max(strength - 0.05, 0.0)
                select_bg = mix(self.field, accent, strength)
            select_fg = self.text
        return replace(self, accent=accent, accent_text=readable_on(accent),
                       accent_hover=mix(accent, "#ffffff" if self.dark else "#000000", 0.15),
                       select_bg=select_bg, select_fg=select_fg)


def _readable(color: str, backgrounds: tuple[str, ...], toward: str, minimum: float = 4.5) -> str:
    """Nudge ``color`` toward ``toward`` until it reads well (WCAG ``minimum``) on every background."""
    for step in range(21):
        candidate = mix(color, toward, step / 20)
        if all(contrast(candidate, b) >= minimum for b in backgrounds):
            return candidate
    return toward


def with_background(base: Palette, background: str) -> Palette:
    """Rebuild ``base`` around a custom window background.

    Panels, input fields, borders and hover shades are derived from the background; text, secondary
    text and the strength colours are chosen (or nudged) so they stay readable on it.
    """
    bg = background.lower()
    dark = luminance(bg) < 0.18
    near = ("#f2f2f2", "#ffffff") if dark else ("#1f2328", "#000000")
    text = next((c for c in (base.text, *near) if contrast(c, bg) >= 7),
                max(("#ffffff", "#000000"), key=lambda c: contrast(c, bg)))
    if dark:  # panels and fields slightly lighter than the window
        field, surface, button = mix(bg, text, 0.04), mix(bg, text, 0.08), mix(bg, text, 0.09)
        hover, pressed, trough = mix(bg, text, 0.15), mix(bg, text, 0.22), mix(bg, text, 0.12)
    else:  # fields whiter, panels slightly darker
        field = button = mix(bg, "#ffffff", 0.8)
        surface = mix(bg, text, 0.05)
        hover, pressed, trough = mix(bg, text, 0.06), mix(bg, text, 0.12), mix(bg, text, 0.09)
    # On mid-tone backgrounds, shading toward the text colour can cost too much contrast: push
    # any shade that text sits on back the other way until text reads well (WCAG 4.5:1).
    away = "#000000" if luminance(text) > 0.5 else "#ffffff"
    field, surface, button, hover, pressed = (_readable(shade, (text,), away)
                                              for shade in (field, surface, button, hover, pressed))
    border = text if base.key == "high_contrast" else mix(bg, text, 0.22)
    surfaces = (bg, field, surface)
    # Strength colours and accent come from a theme of the same brightness, then are checked for contrast.
    source = base if base.dark == dark else PALETTES["dark" if dark else "light"]
    tones = {t: _readable(getattr(source, t), surfaces, text)
             for t in ("danger", "warning", "fair", "success", "strong")}
    return replace(base, dark=dark, bg=bg, surface=surface, field=field, text=text,
                   muted=_readable(mix(text, bg, 0.4), surfaces, text), border=border, button=button,
                   hover=hover, pressed=pressed, trough=trough, accent=source.accent, **tones)


PALETTES: dict[str, Palette] = {p.key: p for p in (
    Palette("light", "Light", False, bg="#f4f5f7", surface="#e9ecf0", field="#ffffff", text="#1f2328",
            muted="#5c636d", border="#c5cad3", button="#ffffff", hover="#eceff3", pressed="#dfe3e9",
            trough="#e1e4e9", accent="#2563eb", danger="#c62828", warning="#b13a08", fair="#8a6100",
            success="#276c2b", strong="#1b5e20", select_strength=0.22),
    Palette("dark", "Dark", True, bg="#1e1f22", surface="#2b2d31", field="#26282c", text="#e6e6e6",
            muted="#a0a6ad", border="#3d4047", button="#2f3136", hover="#3a3d43", pressed="#46494f",
            trough="#34363b", accent="#4c8dff", danger="#ff6b6b", warning="#ffa94d", fair="#f2c94c",
            success="#63d684", strong="#3ddc84", select_strength=0.4),
    Palette("midnight", "Midnight", True, bg="#0f172a", surface="#1e293b", field="#131c31", text="#e2e8f0",
            muted="#94a3b8", border="#334155", button="#1e293b", hover="#273449", pressed="#334155",
            trough="#243047", accent="#38bdf8", danger="#f87171", warning="#fb923c", fair="#facc15",
            success="#4ade80", strong="#22c55e", select_strength=0.35),
    # Deep blue-black with a soft violet accent (bright enough to read as text, so buttons get dark text).
    Palette("twilight", "Twilight", True, bg="#1b1b28", surface="#282737", field="#21202f", text="#f0eef9",
            muted="#a8a5bf", border="#3b3952", button="#2a2939", hover="#343347", pressed="#403e56",
            trough="#302e44", accent="#957dff", danger="#ff7a8a", warning="#ffab5e", fair="#f5cf5a",
            success="#5fd99a", strong="#3fd17f", select_strength=0.35),
    Palette("sepia", "Sepia", False, bg="#f5efe3", surface="#ebe2d1", field="#fffbf3", text="#3b3127",
            muted="#6e5f4e", border="#d3c6b0", button="#fffbf3", hover="#f0e7d6", pressed="#e4d8c3",
            trough="#e6dccb", accent="#b45f2a", danger="#b3261e", warning="#a84300", fair="#7a5a00",
            success="#2f6b2f", strong="#1f5420", select_strength=0.25),
    Palette("high_contrast", "High contrast", True, bg="#000000", surface="#000000", field="#000000",
            text="#ffffff", muted="#d0d0d0", border="#ffffff", button="#000000", hover="#262626",
            pressed="#404040", trough="#262626", accent="#ffd600", danger="#ff6e6e", warning="#ffa54f",
            fair="#ffe066", success="#69f0ae", strong="#33ff88", select_strength=1.0),
)}

THEME_CHOICES = {"system": "Follow Windows" if sys.platform == "win32" else "Follow system",
                 **{k: p.label for k, p in PALETTES.items()}}
ACCENT_PRESETS = (("Blue", "#2563eb"), ("Sky", "#0284c7"), ("Teal", "#0d9488"), ("Green", "#16a34a"),
                  ("Purple", "#7c3aed"), ("Pink", "#db2777"), ("Orange", "#ea580c"), ("Red", "#dc2626"))
BACKGROUND_PRESETS = (("Navy", "#0f172a"), ("Charcoal", "#1e1f22"), ("Black", "#000000"),
                      ("Forest", "#0f2318"), ("Plum", "#1f1530"), ("Purple", "#2e1065"), ("Slate", "#2a3340"),
                      ("Light grey", "#f4f5f7"), ("Warm white", "#f5efe3"), ("Pale blue", "#e8f1fb"))
RATING_TONES = {"Very Weak": "danger", "Weak": "warning", "Fair": "fair", "Strong": "success",
                "Very Strong": "strong"}
TONES = ("muted", "danger", "warning", "fair", "success", "strong", "accent")

DENSITY_PADDING = {"compact": 4, "normal": 10, "comfortable": 18}
DENSITY_LABELS = {"compact": "Compact", "normal": "Normal", "comfortable": "Comfortable"}
OPTIONAL_COLUMNS = ("username", "folder", "strength", "modified")
COLUMN_LABELS = {"username": "Username / email", "folder": "Folder", "strength": "Strength",
                 "modified": "Modified"}
MIN_FONT_SIZE, MAX_FONT_SIZE = 8, 24
DEFAULT_UI_SIZE, DEFAULT_MONO_SIZE = 10, 11
#: Default fonts, best first. The first one installed is used; otherwise the system's own UI font.
#: Cascadia Mono rather than Cascadia Code: the "Code" variant has ligatures that can merge
#: characters like "!=" or "->" into one symbol - bad for reading passwords.
if sys.platform == "win32":
    PREFERRED_UI_FONTS = ("Segoe UI Variable Text",)  # Windows 11's interface font
    PREFERRED_MONO_FONTS = ("Cascadia Mono", "Consolas")
else:  # Ubuntu's fonts (Ubuntu Sans from 24.04), then those of other Linux desktops
    PREFERRED_UI_FONTS = ("Ubuntu Sans", "Ubuntu", "Noto Sans", "Cantarell", "DejaVu Sans")
    PREFERRED_MONO_FONTS = ("Ubuntu Sans Mono", "Ubuntu Mono", "Noto Sans Mono", "DejaVu Sans Mono",
                            "Liberation Mono")


# ================================================================ preferences
DEFAULT_THEME = "midnight"  # dark navy-blue


@dataclass
class Appearance:
    theme: str = DEFAULT_THEME
    accent: str = ""  # "" = the theme's own accent
    background: str = ""  # "" = the theme's own background
    ui_font: str = ""  # "" = default (the first of PREFERRED_UI_FONTS installed, else the system's)
    ui_size: int = DEFAULT_UI_SIZE
    mono_font: str = ""  # "" = default (the first of PREFERRED_MONO_FONTS installed)
    mono_size: int = DEFAULT_MONO_SIZE
    density: str = "normal"
    columns: list[str] = field(default_factory=lambda: list(OPTIONAL_COLUMNS))
    highlight_weak: bool = True
    striped_rows: bool = False

    def to_dict(self) -> dict:
        return asdict(self)

    def copy(self) -> "Appearance":
        return Appearance.from_dict(self.to_dict())

    @classmethod
    def from_dict(cls, data: dict | None) -> "Appearance":
        """Build from saved settings, ignoring anything invalid."""
        a = cls()
        data = data if isinstance(data, dict) else {}
        if data.get("theme") in THEME_CHOICES:
            a.theme = data["theme"]
        for key in ("accent", "background"):
            if valid_color(data.get(key)):
                setattr(a, key, data[key].lower())
        for key in ("ui_font", "mono_font"):
            if isinstance(data.get(key), str):
                setattr(a, key, data[key].strip())
        for key in ("ui_size", "mono_size"):
            value = data.get(key)
            if isinstance(value, int) and not isinstance(value, bool):
                setattr(a, key, min(max(value, MIN_FONT_SIZE), MAX_FONT_SIZE))
        if data.get("density") in DENSITY_PADDING:
            a.density = data["density"]
        if isinstance(data.get("columns"), list):
            a.columns = [c for c in OPTIONAL_COLUMNS if c in data["columns"]]
        for key in ("highlight_weak", "striped_rows"):
            if isinstance(data.get(key), bool):
                setattr(a, key, data[key])
        return a


def system_prefers_dark() -> bool:
    """Is the system set to dark mode for apps? (Windows: Settings > Personalization > Colours;
    Linux: the desktop's dark style, e.g. Ubuntu's Settings > Appearance.)"""
    if sys.platform == "win32":
        try:
            import winreg

            with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                                r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize") as key:
                return winreg.QueryValueEx(key, "AppsUseLightTheme")[0] == 0
        except OSError:
            return False
    return _linux_prefers_dark()


_PORTAL_QUERY = (["gdbus", "call", "--session", "--timeout", "1", "--dest", "org.freedesktop.portal.Desktop",
                  "--object-path", "/org/freedesktop/portal/desktop", "--method",
                  "org.freedesktop.portal.Settings.Read", "org.freedesktop.appearance", "color-scheme"], "portal")


def _gtk_theme_query(schema: str) -> tuple[list[str], str]:
    return ["gsettings", "get", schema, "gtk-theme"], "gtk-theme"


def linux_dark_queries(desktop: str) -> list[tuple[list[str], str]]:
    """What to ask, best first, for the desktop named in XDG_CURRENT_DESKTOP (e.g. "ubuntu:GNOME",
    "X-Cinnamon", "MATE"): the desktop portal's colour scheme (GNOME, KDE, recent Cinnamon), then the
    desktop's own settings - Cinnamon and MATE only have a theme name, like "Mint-Y-Dark"."""
    desktop = desktop.lower()
    queries = [_PORTAL_QUERY]
    if "cinnamon" in desktop:
        queries.append(_gtk_theme_query("org.cinnamon.desktop.interface"))
    elif "mate" in desktop:
        queries.append(_gtk_theme_query("org.mate.interface"))
    queries += [(["gsettings", "get", "org.gnome.desktop.interface", "color-scheme"], "gnome"),
                _gtk_theme_query("org.gnome.desktop.interface")]
    return queries


def linux_dark_answer(kind: str, output: str) -> bool | None:
    """Read one query's output: True/False, or None when it doesn't say."""
    output = output.strip().lower()
    if kind == "portal":  # e.g. "(<<uint32 1>>,)": 1 = prefer dark, 2 = prefer light, 0 = no preference
        match = re.search(r"uint32\s+(\d)", output)
        return {"1": True, "2": False}.get(match.group(1)) if match else None
    if kind == "gnome":  # 'prefer-dark', 'prefer-light' or 'default' (no preference: ask the theme name)
        return True if "prefer-dark" in output else False if "prefer-light" in output else None
    return "dark" in output if output else None  # a theme name like 'Yaru-dark' or 'Mint-Y-Dark-Aqua'


def _linux_prefers_dark() -> bool:
    import os
    import shutil
    import subprocess

    for command, kind in linux_dark_queries(os.environ.get("XDG_CURRENT_DESKTOP", "")):
        if shutil.which(command[0]) is None:
            continue
        try:
            result = subprocess.run(command, capture_output=True, text=True, timeout=2)
        except (OSError, subprocess.SubprocessError):
            continue
        answer = linux_dark_answer(kind, result.stdout) if result.returncode == 0 else None
        if answer is not None:
            return answer
    return False


def resolve_palette(appearance: Appearance) -> Palette:
    key = appearance.theme
    if key == "system":
        key = "dark" if system_prefers_dark() else "light"
    palette = PALETTES.get(key, PALETTES["light"])
    if valid_color(appearance.background):
        palette = with_background(palette, appearance.background)
    return palette.with_accent(appearance.accent or None)


_current: Palette = PALETTES["light"].with_accent()
_appearance: Appearance = Appearance()


def palette() -> Palette:
    """The palette currently applied."""
    return _current


def current_appearance() -> Appearance:
    return _appearance


def rating_color(rating: str) -> str:
    return getattr(_current, RATING_TONES.get(rating, "muted"))


def tone_style(tone: str, variant: str = "") -> str:
    """ttk style name for a coloured label, e.g. tone_style("danger", "Stat") -> "Stat.Danger.TLabel"."""
    name = f"{tone.capitalize()}.TLabel"
    return f"{variant}.{name}" if variant else name


def rating_style(rating: str, variant: str = "") -> str:
    return tone_style(RATING_TONES.get(rating, "muted"), variant)


# ======================================================================= fonts
_FONTS: dict[str, tkfont.Font] = {}  # keep references, or Tk deletes the named fonts
_DEFAULT_FAMILIES: dict[str, str] = {}
_FAMILIES: list[str] | None = None
_MONO_FAMILIES: list[str] | None = None


def font_families(root: tk.Misc) -> list[str]:
    global _FAMILIES
    if _FAMILIES is None:
        _FAMILIES = sorted({f for f in tkfont.families(root) if not f.startswith("@")}, key=str.lower)
    return _FAMILIES


def monospace_families(root: tk.Misc) -> list[str]:
    """Installed fixed-width fonts (computed once - it takes about a second)."""
    global _MONO_FAMILIES
    if _MONO_FAMILIES is None:
        probe = tkfont.Font(root=root, size=10)
        found = []
        for family in font_families(root):
            probe.configure(family=family)
            if probe.measure("iiiiiiii") == probe.measure("WWWWWWWW") and probe.metrics("fixed"):
                found.append(family)
        _MONO_FAMILIES = found
    return _MONO_FAMILIES


def default_ui_family(root: tk.Misc) -> str:
    """The first of PREFERRED_UI_FONTS installed (Segoe UI Variable Text on Windows 11, Ubuntu Sans on
    Ubuntu), else the system's own UI font (Segoe UI on Windows)."""
    if "ui" not in _DEFAULT_FAMILIES:
        families = set(font_families(root))
        system = tkfont.nametofont("TkDefaultFont", root=root).actual("family")  # read before we change it
        _DEFAULT_FAMILIES["ui"] = next((f for f in PREFERRED_UI_FONTS if f in families), system)
    return _DEFAULT_FAMILIES["ui"]


def default_mono_family(root: tk.Misc) -> str:
    """The first of PREFERRED_MONO_FONTS installed, else Tk's fixed-width font."""
    if "mono" not in _DEFAULT_FAMILIES:
        families = set(font_families(root))
        preferred = next((f for f in PREFERRED_MONO_FONTS if f in families), None)
        _DEFAULT_FAMILIES["mono"] = preferred or tkfont.nametofont("TkFixedFont", root=root).actual("family")
    return _DEFAULT_FAMILIES["mono"]


def resolved_fonts(root: tk.Misc, appearance: Appearance) -> tuple[str, str]:
    """(ui family, mono family) actually used - falls back if a saved font isn't installed."""
    families = set(font_families(root))
    ui = appearance.ui_font if appearance.ui_font in families else default_ui_family(root)
    mono = appearance.mono_font if appearance.mono_font in families else default_mono_family(root)
    return ui, mono


def _named(root: tk.Misc, name: str, **options) -> None:
    if name in _FONTS:
        _FONTS[name].configure(**options)
    else:
        _FONTS[name] = tkfont.Font(root=root, name=name, exists=False, **options)


def _configure_fonts(root: tk.Misc, a: Appearance) -> None:
    default_ui_family(root)  # capture the originals before changing them
    ui, mono = resolved_fonts(root, a)
    size = a.ui_size
    for name in ("TkDefaultFont", "TkTextFont", "TkMenuFont", "TkCaptionFont", "TkIconFont", "TkTooltipFont"):
        tkfont.nametofont(name, root=root).configure(family=ui, size=size)
    tkfont.nametofont("TkSmallCaptionFont", root=root).configure(family=ui, size=max(size - 1, MIN_FONT_SIZE))
    tkfont.nametofont("TkHeadingFont", root=root).configure(family=ui, size=size, weight="bold")
    tkfont.nametofont("TkFixedFont", root=root).configure(family=mono, size=a.mono_size)
    _named(root, "LPVBold", family=ui, size=size, weight="bold")
    _named(root, "LPVTitle", family=ui, size=size + 4, weight="bold")
    _named(root, "LPVHeading", family=ui, size=size + 11, weight="bold")
    _named(root, "LPVStat", family=ui, size=size + 3, weight="bold")
    _named(root, "LPVBig", family=ui, size=size + 17, weight="bold")
    _named(root, "LPVMono", family=mono, size=a.mono_size)
    _named(root, "LPVMonoLarge", family=mono, size=a.mono_size + 2)


# ====================================================================== styles
def _configure_styles(root: tk.Misc, p: Palette, a: Appearance) -> None:
    style = ttk.Style(root)
    if style.theme_use() != "clam":
        style.theme_use("clam")
    flat = {"lightcolor": p.button, "darkcolor": p.button, "bordercolor": p.border}

    style.configure(".", background=p.bg, foreground=p.text, fieldbackground=p.field, bordercolor=p.border,
                    lightcolor=p.bg, darkcolor=p.bg, troughcolor=p.trough, selectbackground=p.select_bg,
                    selectforeground=p.select_fg, insertcolor=p.text, focuscolor=p.accent,
                    arrowcolor=p.text, font="TkDefaultFont")
    style.map(".", foreground=[("disabled", p.muted)], background=[("disabled", p.bg)])
    style.configure("TFrame", background=p.bg)
    style.configure("TLabel", background=p.bg, foreground=p.text)
    style.configure("Heading.TLabel", font="LPVHeading")
    style.configure("Title.TLabel", font="LPVTitle")
    style.configure("Bold.TLabel", font="LPVBold")
    for tone in TONES:
        color = getattr(p, tone)
        style.configure(tone_style(tone), foreground=color)
        style.configure(tone_style(tone, "Bold"), foreground=color, font="LPVBold")
        style.configure(tone_style(tone, "Stat"), foreground=color, font="LPVStat")
        style.configure(tone_style(tone, "Big"), foreground=color, font="LPVBig")
    style.configure("Mono.TLabel", font="LPVMono")

    # "raised" with matching light/dark colours = a flat button with a 1px outline (visible in every theme).
    style.configure("TButton", background=p.button, foreground=p.text, padding=(10, 4), relief="raised", **flat)
    style.map("TButton",
              relief=[("pressed", "sunken")],
              background=[("disabled", p.bg), ("pressed", p.pressed), ("active", p.hover)],
              lightcolor=[("pressed", p.pressed), ("active", p.hover)],
              darkcolor=[("pressed", p.pressed), ("active", p.hover)],
              bordercolor=[("focus", p.accent)])
    style.configure("Small.TButton", padding=(6, 1), width=-5)  # compact buttons in the details pane
    style.configure("Toolbar.TButton", padding=(12, 4), width=0)  # sized to their labels
    style.configure("Accent.TButton", background=p.accent, foreground=p.accent_text, lightcolor=p.accent,
                    darkcolor=p.accent, bordercolor=p.accent)
    style.map("Accent.TButton",
              background=[("disabled", p.trough), ("pressed", p.accent_hover), ("active", p.accent_hover)],
              foreground=[("disabled", p.muted)],
              lightcolor=[("active", p.accent_hover)], darkcolor=[("active", p.accent_hover)],
              bordercolor=[("focus", p.text)])

    field = {"fieldbackground": p.field, "foreground": p.text, "insertcolor": p.text, "bordercolor": p.border,
             "lightcolor": p.field, "darkcolor": p.field, "padding": 4}
    style.configure("TEntry", **field)
    style.map("TEntry", fieldbackground=[("readonly", p.surface), ("disabled", p.bg)],
              bordercolor=[("focus", p.accent)], lightcolor=[("focus", p.accent)])
    style.configure("TCombobox", background=p.button, arrowcolor=p.text, **field)
    style.map("TCombobox",
              fieldbackground=[("readonly", p.field), ("disabled", p.bg)],
              selectbackground=[("readonly", p.field)], selectforeground=[("readonly", p.text)],
              background=[("active", p.hover), ("pressed", p.pressed)],
              bordercolor=[("focus", p.accent)], lightcolor=[("focus", p.accent)])
    style.configure("TSpinbox", background=p.button, arrowcolor=p.text, **field)
    style.map("TSpinbox", bordercolor=[("focus", p.accent)], lightcolor=[("focus", p.accent)],
              background=[("active", p.hover)])

    for widget in ("TCheckbutton", "TRadiobutton"):
        style.configure(widget, background=p.bg, foreground=p.text, indicatorbackground=p.field,
                        indicatorforeground=p.text, upperbordercolor=p.border, lowerbordercolor=p.border,
                        focuscolor=p.bg)
        style.map(widget,
                  background=[("active", p.bg)],
                  indicatorbackground=[("disabled", p.bg), ("selected", p.accent), ("pressed", p.hover)],
                  indicatorforeground=[("selected", p.accent_text)],
                  upperbordercolor=[("selected", p.accent), ("focus", p.accent)],
                  lowerbordercolor=[("selected", p.accent), ("focus", p.accent)])

    rowheight = tkfont.nametofont("TkDefaultFont", root=root).metrics("linespace") + DENSITY_PADDING[a.density]
    style.configure("Treeview", background=p.field, fieldbackground=p.field, foreground=p.text,
                    bordercolor=p.border, lightcolor=p.field, darkcolor=p.field, rowheight=rowheight)
    style.map("Treeview", background=[("selected", p.select_bg)], foreground=[("selected", p.select_fg)])
    style.configure("Treeview.Heading", background=p.surface, foreground=p.text, bordercolor=p.border,
                    lightcolor=p.surface, darkcolor=p.surface, relief="flat", padding=(6, 4), font="TkHeadingFont")
    style.map("Treeview.Heading", background=[("active", p.hover)])

    for orient in ("Vertical", "Horizontal"):
        style.configure(f"{orient}.TScrollbar", background=p.button, troughcolor=p.bg, bordercolor=p.bg,
                        arrowcolor=p.muted, lightcolor=p.button, darkcolor=p.button, gripcount=0)
        style.map(f"{orient}.TScrollbar", background=[("pressed", p.pressed), ("active", p.hover)])
    style.configure("Horizontal.TScale", background=p.accent, troughcolor=p.trough, bordercolor=p.border,
                    lightcolor=p.accent, darkcolor=p.accent)
    style.map("Horizontal.TScale", background=[("active", p.accent_hover)])
    style.configure("TSeparator", background=p.border)
    style.configure("TPanedwindow", background=p.bg)
    style.configure("Sash", sashthickness=6, gripcount=0, background=p.bg, lightcolor=p.bg, darkcolor=p.bg,
                    bordercolor=p.bg)
    _configure_checkbox(root, style, p)
    style.configure("TLabelframe", background=p.bg, bordercolor=p.border, lightcolor=p.bg, darkcolor=p.bg)
    style.configure("TLabelframe.Label", background=p.bg, foreground=p.text, font="LPVBold")
    style.configure("TNotebook", background=p.bg, bordercolor=p.border, lightcolor=p.bg, darkcolor=p.bg,
                    tabmargins=(0, 0, 0, 0))
    style.configure("TNotebook.Tab", background=p.surface, foreground=p.muted, bordercolor=p.border,
                    lightcolor=p.surface, darkcolor=p.surface, padding=(12, 5))
    style.map("TNotebook.Tab",
              background=[("selected", p.bg), ("active", p.hover)],
              foreground=[("selected", p.text), ("active", p.text)],
              lightcolor=[("selected", p.bg)], darkcolor=[("selected", p.bg)])

    # A flat, themeable menu bar (the native Windows menu bar can't be recoloured).
    style.configure("Menubar.TFrame", background=p.surface)
    style.configure("Menubar.TMenubutton", background=p.surface, foreground=p.text, padding=(10, 4), width=0,
                    relief="flat", borderwidth=0, lightcolor=p.surface, darkcolor=p.surface,
                    bordercolor=p.surface)
    style.map("Menubar.TMenubutton", background=[("pressed", p.select_bg), ("active", p.hover)],
              foreground=[("pressed", p.select_fg)])
    style.layout("Menubar.TMenubutton", [("Menubutton.border", {"sticky": "nswe", "children": [
        ("Menubutton.padding", {"sticky": "nswe", "children": [("Menubutton.label", {"sticky": "nswe"})]})]})])
    style.configure("Toolbar.TFrame", background=p.bg)


_CHECK_IMAGES: dict[str, tk.PhotoImage] = {}


def _in_round_rect(x: float, y: float, x0: float, y0: float, x1: float, y1: float, r: float) -> bool:
    if x < x0 or x > x1 or y < y0 or y > y1:
        return False
    cx, cy = min(max(x, x0 + r), x1 - r), min(max(y, y0 + r), y1 - r)
    return (x - cx) ** 2 + (y - cy) ** 2 <= r * r


def _segment_distance(x: float, y: float, ax: float, ay: float, bx: float, by: float) -> float:
    dx, dy = bx - ax, by - ay
    t = max(0.0, min(1.0, ((x - ax) * dx + (y - ay) * dy) / (dx * dx + dy * dy)))
    return ((x - ax - t * dx) ** 2 + (y - ay - t * dy) ** 2) ** 0.5


def _draw_checkbox(image: tk.PhotoImage, size: int, gap: int, p: Palette, outer: str, inner: str,
                   check: str | None) -> None:
    """Anti-aliased rounded checkbox (optionally ticked), drawn pixel by pixel - no image files needed."""
    samples = 3
    radius, border = size * 0.22, max(1.0, size / 14)
    tick = [(0.25 * size, 0.53 * size), (0.43 * size, 0.71 * size), (0.76 * size, 0.33 * size)]
    half_width = max(0.8, size * 0.065)
    rows = []
    for y in range(size):
        row = []
        for x in range(size):
            outer_hits = inner_hits = tick_hits = 0
            for sy in range(samples):
                for sx in range(samples):
                    px, py = x + (sx + 0.5) / samples, y + (sy + 0.5) / samples
                    if _in_round_rect(px, py, 0.5, 0.5, size - 0.5, size - 0.5, radius):
                        outer_hits += 1
                        if _in_round_rect(px, py, 0.5 + border, 0.5 + border, size - 0.5 - border,
                                          size - 0.5 - border, max(radius - border, 0)):
                            inner_hits += 1
                    if check and min(_segment_distance(px, py, *tick[0], *tick[1]),
                                     _segment_distance(px, py, *tick[1], *tick[2])) <= half_width:
                        tick_hits += 1
            n = samples * samples
            color = mix(mix(p.bg, outer, outer_hits / n), inner, inner_hits / n)
            if check:
                color = mix(color, check, tick_hits / n)
            row.append(color)
        rows.append("{" + " ".join(row) + "}")
    image.blank()
    image.configure(width=size + gap, height=size)  # the transparent strip spaces the label
    image.put(" ".join(rows), to=(0, 0))


def draw_strokes(image: tk.PhotoImage, width: int, height: int, strokes: list[list[tuple[float, float]]],
                 half_width: float, background: str, color: str) -> None:
    """Anti-aliased lines (each stroke is a list of points) on a solid background, drawn pixel by pixel."""
    samples = 3
    segments = [(a, b) for stroke in strokes for a, b in zip(stroke, stroke[1:])]
    rows = []
    for y in range(height):
        row = []
        for x in range(width):
            hits = 0
            for sy in range(samples):
                for sx in range(samples):
                    px, py = x + (sx + 0.5) / samples, y + (sy + 0.5) / samples
                    if any(_segment_distance(px, py, *a, *b) <= half_width for a, b in segments):
                        hits += 1
            row.append(mix(background, color, hits / (samples * samples)))
        rows.append("{" + " ".join(row) + "}")
    image.blank()
    image.configure(width=width, height=height)
    image.put(" ".join(rows), to=(0, 0))


def _configure_checkbox(root: tk.Misc, style: ttk.Style, p: Palette) -> None:
    """Replace clam's "X" checkbox with a rounded box and a tick in the theme colours."""
    size = max(12, round(tkfont.nametofont("TkDefaultFont", root=root).metrics("linespace") * 0.8))
    gap = max(5, size // 2)
    looks = {
        "unchecked": (p.border, p.field, None),
        "unchecked_hover": (p.accent, p.field, None),
        "checked": (p.accent, p.accent, p.accent_text),
        "checked_hover": (p.accent_hover, p.accent_hover, p.accent_text),
        "disabled": (p.border, p.bg, None),
    }
    for name, (outer, inner, check) in looks.items():
        if name not in _CHECK_IMAGES:
            _CHECK_IMAGES[name] = tk.PhotoImage(master=root, name=f"lpv_checkbox_{name}")
        _draw_checkbox(_CHECK_IMAGES[name], size, gap, p, outer, inner, check)
    if "LPV.Check.indicator" not in style.element_names():
        images = _CHECK_IMAGES
        style.element_create("LPV.Check.indicator", "image", images["unchecked"],
                             ("disabled", images["disabled"]),
                             ("selected", "active", images["checked_hover"]),
                             ("selected", images["checked"]),
                             ("active", images["unchecked_hover"]), sticky="w")
    style.layout("TCheckbutton", [("Checkbutton.padding", {"sticky": "nswe", "children": [
        ("LPV.Check.indicator", {"side": "left", "sticky": ""}),
        ("Checkbutton.focus", {"side": "left", "sticky": "w", "children": [
            ("Checkbutton.label", {"sticky": "nswe"})]})]})])


def _configure_options(root: tk.Misc, p: Palette) -> None:
    """Defaults for classic Tk widgets created from now on (menus, combobox drop-downs...)."""
    options = {
        "*Menu.background": p.surface, "*Menu.foreground": p.text, "*Menu.activeBackground": p.select_bg,
        "*Menu.activeForeground": p.select_fg, "*Menu.selectColor": p.accent, "*Menu.relief": "flat",
        "*Menu.activeBorderWidth": 0, "*Menu.disabledForeground": p.muted, "*Menu.font": "TkMenuFont",
        "*TCombobox*Listbox.background": p.field, "*TCombobox*Listbox.foreground": p.text,
        "*TCombobox*Listbox.selectBackground": p.select_bg, "*TCombobox*Listbox.selectForeground": p.select_fg,
        "*TCombobox*Listbox.font": "TkDefaultFont",
    }
    for pattern, value in options.items():
        root.option_add(pattern, value)


# ============================================================ classic widgets
def style_text(widget: tk.Text) -> None:
    p = _current
    readonly = getattr(widget, "lpv_readonly", False)
    background = p.surface if readonly else p.field
    # Read-only text normally stands out by its shade; outline it when the shade matches the window.
    outlined = not readonly or background == p.bg
    widget.configure(background=background, foreground=p.text, insertbackground=p.text,
                     selectbackground=p.select_bg, selectforeground=p.select_fg, inactiveselectbackground=p.select_bg,
                     relief="flat", borderwidth=0, highlightthickness=1 if outlined else 0,
                     highlightbackground=p.border, highlightcolor=p.border if readonly else p.accent, padx=6, pady=4)


def style_listbox(widget: tk.Listbox) -> None:
    p = _current
    widget.configure(background=p.field, foreground=p.text, selectbackground=p.select_bg,
                     selectforeground=p.select_fg, relief="flat", borderwidth=0, highlightthickness=1,
                     highlightbackground=p.border, highlightcolor=p.accent, activestyle="none")


def style_menu(widget: tk.Menu) -> None:
    p = _current
    widget.configure(background=p.surface, foreground=p.text, activebackground=p.select_bg,
                     activeforeground=p.select_fg, selectcolor=p.accent, disabledforeground=p.muted,
                     relief="flat", activeborderwidth=0, font="TkMenuFont")


def _style_combobox_popdown(widget: ttk.Combobox, p: Palette) -> None:
    try:
        popdown = widget.tk.call("ttk::combobox::PopdownWindow", widget)
        widget.tk.call(f"{popdown}.f.l", "configure", "-background", p.field, "-foreground", p.text,
                       "-selectbackground", p.select_bg, "-selectforeground", p.select_fg,
                       "-font", "TkDefaultFont")
    except tk.TclError:
        pass


def _restyle(widget: tk.Misc, p: Palette) -> None:
    try:
        if isinstance(widget, (tk.Tk, tk.Toplevel)):
            widget.configure(background=p.bg)
            if widget.winfo_ismapped():
                set_window_frame(widget)
        cls = widget.winfo_class()
        if cls == "Text":
            style_text(widget)
        elif cls == "Listbox":
            style_listbox(widget)
        elif cls == "Menu":
            style_menu(widget)
        elif cls == "TCombobox":
            _style_combobox_popdown(widget, p)
        elif cls == "Canvas" and not hasattr(widget, "on_theme_change"):
            widget.configure(background=p.bg)
        hook = getattr(widget, "on_theme_change", None)
        if callable(hook):
            hook()
        children = widget.winfo_children()
    except tk.TclError:
        return  # destroyed while we were walking
    for child in children:
        _restyle(child, p)


# ============================================================ window chrome
if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    try:
        _dwmapi = ctypes.WinDLL("dwmapi")
        _dwmapi.DwmSetWindowAttribute.argtypes = [wintypes.HWND, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD]
        _dwmapi.DwmSetWindowAttribute.restype = ctypes.c_long
    except OSError:
        _dwmapi = None
    _user32 = ctypes.WinDLL("user32")
    _user32.GetParent.argtypes = [wintypes.HWND]
    _user32.GetParent.restype = wintypes.HWND
    _user32.SetWindowPos.argtypes = [wintypes.HWND, wintypes.HWND, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                                     ctypes.c_int, wintypes.UINT]


def set_window_frame(window: tk.Misc) -> None:
    """Dark/light title bar to match the theme (Windows 10 2004+; colours on Windows 11)."""
    if sys.platform != "win32" or _dwmapi is None:
        return
    p = _current
    try:
        window.update_idletasks()
        hwnd = _user32.GetParent(window.winfo_id()) or window.winfo_id()
        dark = ctypes.c_int(1 if p.dark else 0)
        if _dwmapi.DwmSetWindowAttribute(hwnd, 20, ctypes.byref(dark), ctypes.sizeof(dark)) != 0:
            _dwmapi.DwmSetWindowAttribute(hwnd, 19, ctypes.byref(dark), ctypes.sizeof(dark))  # older Windows 10
        for attribute, color in ((35, p.bg), (36, p.text), (34, p.border)):  # caption, caption text, border
            r, g, b = _rgb(color)
            value = wintypes.DWORD(r | (g << 8) | (b << 16))
            _dwmapi.DwmSetWindowAttribute(hwnd, attribute, ctypes.byref(value), ctypes.sizeof(value))
        # NOSIZE | NOMOVE | NOZORDER | NOACTIVATE | FRAMECHANGED: repaint the frame now.
        _user32.SetWindowPos(hwnd, None, 0, 0, 0, 0, 0x0001 | 0x0002 | 0x0004 | 0x0010 | 0x0020)
    except (OSError, tk.TclError):
        pass


def reveal(window: tk.Toplevel) -> None:
    """Show a window with its themed title bar already in place (no white flash)."""
    try:
        window.attributes("-alpha", 0.0)
    except tk.TclError:
        pass
    window.configure(background=_current.bg)
    window.deiconify()
    set_window_frame(window)
    try:
        window.attributes("-alpha", 1.0)
    except tk.TclError:
        pass


# ======================================================================= apply
_bound_interp = None


def apply(root: tk.Misc, appearance: Appearance) -> Palette:
    """Apply ``appearance`` to the whole application, live."""
    global _current, _appearance, _bound_interp
    if root.tk is not _bound_interp:  # a new Tk root: fonts/images from an old one are gone
        _FONTS.clear()
        _CHECK_IMAGES.clear()
        _bound_interp = root.tk
    _current = resolve_palette(appearance)
    _appearance = appearance.copy()
    _configure_fonts(root, appearance)
    _configure_styles(root, _current, appearance)
    _configure_options(root, _current)
    _restyle(root, _current)
    return _current
