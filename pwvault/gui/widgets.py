"""Reusable Tk widgets. All colours and fonts come from the active theme."""

from __future__ import annotations

import tkinter as tk
from datetime import datetime
from tkinter import ttk

from ..entropy import StrengthReport, analyze_password
from . import theme

MASK = "•"


def fmt_time(timestamp: float | None, with_time: bool = False) -> str:
    if not timestamp:
        return ""
    try:
        return datetime.fromtimestamp(timestamp).strftime("%Y-%m-%d %H:%M" if with_time else "%Y-%m-%d")
    except (OverflowError, OSError, ValueError):
        return ""


def center_on(window: tk.Toplevel, parent: tk.Misc) -> None:
    window.update_idletasks()
    top = parent.winfo_toplevel()
    x = top.winfo_rootx() + (top.winfo_width() - window.winfo_reqwidth()) // 2
    y = top.winfo_rooty() + (top.winfo_height() - window.winfo_reqheight()) // 3
    window.geometry(f"+{max(x, 0)}+{max(y, 0)}")


class Dialog(tk.Toplevel):
    """Modal dialog base: ``result`` is None when cancelled (or when the vault auto-locks)."""

    def __init__(self, parent: tk.Misc, title: str, resizable: bool = False):
        super().__init__(parent)
        self.withdraw()
        self.title(title)
        self.transient(parent.winfo_toplevel())
        self.resizable(resizable, resizable)
        self.configure(background=theme.palette().bg)
        self.result = None
        self.protocol("WM_DELETE_WINDOW", self.cancel)
        self.bind("<Escape>", lambda _e: self.cancel())
        self.body = ttk.Frame(self, padding=16)
        self.body.pack(fill="both", expand=True)

    def show(self):
        center_on(self, self.master)
        previous_grab = self.grab_current()
        theme.reveal(self)
        self.lift()
        try:
            self.grab_set()
        except tk.TclError:
            pass
        self.focus_set()
        self.wait_window()
        # A dialog opened from another dialog hands the modal grab back to it.
        try:
            if previous_grab is not None and previous_grab.winfo_exists():
                previous_grab.grab_set()
        except tk.TclError:
            pass
        return self.result

    def cancel(self) -> None:
        self.result = None
        self.destroy()

    def button_row(self, row: int, buttons: list[tuple[str, object]], columnspan: int = 3,
                   primary: int | None = -1) -> ttk.Frame:
        """Right-aligned buttons; the ``primary`` one (default: last) is drawn in the accent colour."""
        frame = ttk.Frame(self.body)
        frame.grid(row=row, column=0, columnspan=columnspan, sticky="e", pady=(14, 0))
        primary_index = None if primary is None else primary % len(buttons)
        for i, (text, command) in enumerate(buttons):
            style = "Accent.TButton" if i == primary_index else "TButton"
            ttk.Button(frame, text=text, command=command, style=style).pack(side="left", padx=(6, 0))
        return frame


class PasswordField(ttk.Frame):
    """An Entry that masks its contents, with a 'Show' toggle."""

    def __init__(self, master, textvariable: tk.StringVar, width: int = 32, show_toggle: bool = True,
                 font: str | None = "LPVMono"):
        super().__init__(master)
        self.entry = ttk.Entry(self, textvariable=textvariable, show=MASK, width=width, font=font)
        self.entry.pack(side="left", fill="x", expand=True)
        self.visible = tk.BooleanVar(value=False)
        if show_toggle:
            ttk.Checkbutton(self, text="Show", variable=self.visible, command=self._toggle).pack(
                side="left", padx=(6, 0))

    def _toggle(self) -> None:
        self.entry.configure(show="" if self.visible.get() else MASK)

    def focus(self) -> None:
        self.entry.focus_set()


class StrengthMeter(ttk.Frame):
    """Coloured bar + rating text for a password's entropy. Redraws itself when the theme changes."""

    def __init__(self, master, width: int = 180, detail: bool = True):
        super().__init__(master)
        self._width = width
        self._detail = detail
        self._state: tuple[float, str, str] | None = None  # (bits, rating, text)
        self.canvas = tk.Canvas(self, width=width, height=8, highlightthickness=0, bd=0)
        self.canvas.on_theme_change = self._draw  # the theme walker calls this
        self.canvas.pack(side="left", pady=2)
        self._bar = self.canvas.create_rectangle(0, 0, 0, 8, width=0)
        self.label = ttk.Label(self, text="", style="Muted.TLabel")
        self.label.pack(side="left", padx=(8, 0))
        self._draw()

    def show_report(self, report: StrengthReport | None, bits: float | None = None, rating: str | None = None) -> None:
        if report is None and bits is None:
            self._state = None
        else:
            bits = report.effective_bits if report else bits
            rating = report.rating if report else rating
            text = rating
            if self._detail:
                text = f"{rating} - {bits:.0f} bits"
                if report is not None:
                    text += f" (cracked offline in {report.crack_time_offline})"
            self._state = (bits, rating, text)
        self._draw()

    def show_password(self, password: str, user_inputs=()) -> StrengthReport | None:
        report = analyze_password(password, user_inputs) if password else None
        self.show_report(report)
        return report

    def _draw(self) -> None:
        p = theme.palette()
        self.canvas.configure(background=p.trough)
        if self._state is None:
            self.canvas.coords(self._bar, 0, 0, 0, 8)
            self.label.configure(text="", style="Muted.TLabel")
            return
        bits, rating, text = self._state
        self.canvas.coords(self._bar, 0, 0, max(4, min(bits / 100.0, 1.0) * self._width), 8)
        self.canvas.itemconfigure(self._bar, fill=theme.rating_color(rating))
        self.label.configure(text=text, style=theme.rating_style(rating))


class TextArea(tk.Text):
    """An editable multi-line text box styled by the theme."""

    lpv_readonly = False

    def __init__(self, master, **kwargs):
        kwargs.setdefault("wrap", "word")
        kwargs.setdefault("font", "TkTextFont")
        super().__init__(master, **kwargs)
        theme.style_text(self)


class ReadOnlyText(TextArea):
    """Selectable, non-editable text on the theme's surface colour."""

    lpv_readonly = True

    def __init__(self, master, **kwargs):
        kwargs.setdefault("font", "TkDefaultFont")
        super().__init__(master, **kwargs)
        self.configure(state="disabled")

    def set_text(self, text: str) -> None:
        self.configure(state="normal")
        self.delete("1.0", "end")
        self.insert("1.0", text)
        self.configure(state="disabled")


class ThemedListbox(tk.Listbox):
    def __init__(self, master, **kwargs):
        super().__init__(master, **kwargs)
        theme.style_listbox(self)


class ColorSwatches(tk.Canvas):
    """A row of clickable colour squares. ``on_pick(color)`` is called on click."""

    SIZE, GAP = 22, 8

    def __init__(self, master, colors: list[tuple[str, str]], on_pick):
        width = len(colors) * (self.SIZE + self.GAP)
        super().__init__(master, width=width, height=self.SIZE + 6, highlightthickness=0, bd=0)
        self.colors = colors
        self.on_pick = on_pick
        self.selected: str | None = None
        self._draw()

    def select(self, color: str | None) -> None:
        self.selected = color.lower() if color else None
        self._draw()

    def on_theme_change(self) -> None:
        self._draw()

    def _draw(self) -> None:
        p = theme.palette()
        self.configure(background=p.bg)
        self.delete("all")
        for i, (name, color) in enumerate(self.colors):
            x = i * (self.SIZE + self.GAP) + 3
            chosen = self.selected == color.lower()
            item = self.create_rectangle(x, 3, x + self.SIZE, 3 + self.SIZE, fill=color,
                                         outline=p.text if chosen else p.border, width=3 if chosen else 1)
            self.tag_bind(item, "<Button-1>", lambda _e, c=color: self.on_pick(c))
