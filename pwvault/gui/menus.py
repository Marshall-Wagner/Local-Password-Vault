"""App-drawn menus: the menu bar's drop-down menus and the item list's right-click menu.

Windows draws Tk's native menus with a light system border that Tk can't remove or recolour, so it stands out
in the dark themes. These menus are drawn by the app instead, in the theme's colours with a 1-pixel border in
the theme's border colour, and they work like native menus:

* Click a menu name to open it, or press on it and drag to an item. While a menu is open, pointing at another
  menu name opens that one instead.
* Up, Down, Home and End move. Enter or Space chooses. Right opens a submenu or the next menu, Left goes back,
  Esc closes. Alt+letter opens a menu, also while another one is open.
* A click outside the menus closes them without doing anything else, and so does switching to another window.
"""

from __future__ import annotations

import sys
import tkinter as tk
from dataclasses import dataclass
from tkinter import font as tkfont
from tkinter import ttk
from typing import Callable

from . import theme

HOVER_DELAY_MS = 250  # pointing at a submenu item opens it after this long, as on Windows


@dataclass
class MenuItem:
    kind: str  # "command", "radio", "cascade" or "separator"
    label: str = ""
    command: Callable[[], object] | None = None
    accelerator: str = ""
    variable: tk.Variable | None = None
    value: str = ""
    submenu: Menu | None = None

    @property
    def selectable(self) -> bool:
        return self.kind != "separator"

    @property
    def checked(self) -> bool:
        return self.kind == "radio" and self.variable is not None and self.variable.get() == self.value


class Menu:
    """The items of one menu, added with the same calls as tk.Menu. It is drawn only while it is open."""

    def __init__(self, owner: tk.Misc):
        self.owner = owner
        self.items: list[MenuItem] = []

    def add_command(self, label: str, command: Callable[[], object], accelerator: str = "") -> None:
        self.items.append(MenuItem("command", label, command, accelerator))

    def add_radiobutton(self, label: str, value: str, variable: tk.Variable,
                        command: Callable[[], object] | None = None) -> None:
        self.items.append(MenuItem("radio", label, command, variable=variable, value=value))

    def add_cascade(self, label: str, menu: Menu) -> None:
        self.items.append(MenuItem("cascade", label, submenu=menu))

    def add_separator(self) -> None:
        self.items.append(MenuItem("separator"))

    def popup(self, x: int, y: int) -> None:
        """Open as a right-click menu with its top-left corner at screen position x, y."""
        _Session(self.owner).open_at(self, x, y)


class MenuBar(ttk.Frame):
    """A themeable menu bar (the native Windows one can't be recoloured for dark mode)."""

    def __init__(self, master):
        super().__init__(master, style="Menubar.TFrame")
        self.menus: dict[str, tuple[ttk.Menubutton, Menu]] = {}

    def add(self, label: str) -> Menu:
        button = ttk.Menubutton(self, text=label, style="Menubar.TMenubutton", underline=0)
        button.pack(side="left")
        menu = Menu(self)
        self.menus[label] = (button, menu)
        # "break" keeps ttk's own menubutton bindings (a native menu, the pressed look) out of the way.
        button.bind("<ButtonPress-1>", lambda e, l=label: self._press(e, l))
        button.bind("<B1-Motion>", lambda e: self._forward(e, "motion"))
        button.bind("<ButtonRelease-1>", lambda e: self._forward(e, "release") or "break")
        for key in ("<Key-space>", "<Key-Return>", "<Key-Down>"):
            button.bind(key, lambda _e, l=label: self.post(l) or "break")
        return menu

    def submenu(self, _parent: Menu) -> Menu:
        return Menu(self)

    def post(self, label: str) -> None:
        """Open a menu from the keyboard, with its first item highlighted."""
        self._open(label, keyboard=True)

    def label_at(self, x: int, y: int) -> str | None:
        for label, (button, _menu) in self.menus.items():
            if _inside(button, x, y):
                return label
        return None

    def label_for_key(self, keysym: str) -> str | None:
        return next((label for label in self.menus if label[:1].lower() == keysym.lower()), None)

    def show_open(self, open_label: str | None) -> None:
        """Highlight the open menu's name; with none open, show the hover look where the pointer is."""
        try:
            px, py = self.winfo_pointerxy()
        except tk.TclError:
            px = py = -1
        for label, (button, _menu) in self.menus.items():
            try:
                hover = label == open_label or (open_label is None and _inside(button, px, py))
                button.state(["pressed" if label == open_label else "!pressed", "active" if hover else "!active"])
            except tk.TclError:
                pass

    def _session(self) -> _Session | None:
        session = _Session.current
        return session if session is not None and session.bar is self and not session.closed else None

    def _open(self, label: str, keyboard: bool) -> None:
        session = self._session()
        if session is None:
            _Session(self, bar=self).open_bar(label, keyboard)
        elif label != session.bar_label:
            session.open_bar(label, keyboard)

    def _press(self, event, label: str) -> str:
        session = self._session()
        if session is None:
            self._open(label, keyboard=False)
        else:
            session.on_pointer(event, "press")
        return "break"

    def _forward(self, event, kind: str) -> None:
        """While the button is held, Windows may keep sending the pointer's events here."""
        session = self._session()
        if session is not None:
            session.on_pointer(event, kind)


# ===================================================================== internals
def _inside(widget: tk.Misc, x: int, y: int) -> bool:
    try:
        left, top = widget.winfo_rootx(), widget.winfo_rooty()
        return left <= x < left + widget.winfo_width() and top <= y < top + widget.winfo_height()
    except tk.TclError:
        return False


def _take_focus(widget: tk.Misc) -> None:
    widget.focus_force()  # Windows only sends key presses to the menu's own window once it has the focus


if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    class _MonitorInfo(ctypes.Structure):
        _fields_ = [("cbSize", wintypes.DWORD), ("rcMonitor", wintypes.RECT), ("rcWork", wintypes.RECT),
                    ("dwFlags", wintypes.DWORD)]

    try:
        _user32 = ctypes.WinDLL("user32")
        _user32.MonitorFromPoint.argtypes = [wintypes.POINT, wintypes.DWORD]
        _user32.MonitorFromPoint.restype = wintypes.HMONITOR
        _user32.GetMonitorInfoW.argtypes = [wintypes.HMONITOR, ctypes.POINTER(_MonitorInfo)]
        _user32.GetMonitorInfoW.restype = wintypes.BOOL
    except (OSError, AttributeError):
        _user32 = None
else:
    _user32 = None


def _work_area(widget: tk.Misc, x: int, y: int) -> tuple[int, int, int, int]:
    """Left, top, right, bottom of the usable part (without the taskbar) of the monitor at x, y."""
    if _user32 is not None:
        try:
            info = _MonitorInfo(cbSize=ctypes.sizeof(_MonitorInfo))
            monitor = _user32.MonitorFromPoint(wintypes.POINT(int(x), int(y)), 2)  # MONITOR_DEFAULTTONEAREST
            if monitor and _user32.GetMonitorInfoW(monitor, ctypes.byref(info)):
                r = info.rcWork
                return r.left, r.top, r.right, r.bottom
        except (OSError, ValueError, TypeError, ctypes.ArgumentError):
            pass
    return 0, 0, widget.winfo_screenwidth(), widget.winfo_screenheight()


def _fit(x: int, y: int, width: int, height: int, area: tuple[int, int, int, int],
         other_x: int | None = None, other_y: int | None = None) -> tuple[int, int]:
    """Keep a menu on the screen: open it on the other side if there's room there, else slide it in."""
    left, top, right, bottom = area
    if x + width > right:
        x = other_x if other_x is not None and other_x >= left else right - width
    if y + height > bottom:
        y = other_y if other_y is not None and other_y >= top else bottom - height
    return max(left, x), max(top, y)


def _mark(owner: tk.Misc, kind: str, size: int, background: str, color: str) -> tk.PhotoImage:
    """The tick of a chosen option or the pointer of a submenu, cached per Tk instance."""
    root = owner._root()
    cache = root.__dict__.setdefault("_lpv_menu_marks", {})
    key = (kind, size, background, color)
    if key not in cache:
        s = size
        if kind == "tick":
            strokes, half_width = [[(0.12 * s, 0.52 * s), (0.4 * s, 0.8 * s), (0.9 * s, 0.22 * s)]], max(0.75, s * 0.075)
        else:
            strokes, half_width = [[(0.36 * s, 0.18 * s), (0.66 * s, 0.5 * s), (0.36 * s, 0.82 * s)]], max(0.7, s * 0.06)
        image = tk.PhotoImage(master=root)
        theme.draw_strokes(image, s, s, strokes, half_width, background, color)
        cache[key] = image
    return cache[key]


class _MenuCanvas(tk.Canvas):
    def __init__(self, master, session: _Session):
        super().__init__(master, highlightthickness=0, borderwidth=0, takefocus=1)
        self.session = session

    def on_theme_change(self) -> None:
        """Called by the theme engine: an open menu would keep the old colours, so close it."""
        self.session.close(restore_focus=False)


class _Popup:
    """One open menu: a borderless window whose canvas draws the items."""

    def __init__(self, session: _Session, menu: Menu, parent: tk.Misc):
        self.session = session
        self.menu = menu
        self.active: int | None = None
        self.child: _Popup | None = None
        self.child_index: int | None = None
        self.x = self.y = 0
        self.palette = p = theme.palette()

        self.window = window = tk.Toplevel(parent)
        window.withdraw()
        window.overrideredirect(True)
        try:
            window.transient(parent.winfo_toplevel())
            window.attributes("-topmost", True)
        except tk.TclError:
            pass
        self.canvas = canvas = _MenuCanvas(window, session)
        canvas.pack(fill="both", expand=True)
        for sequence, kind in (("<Motion>", "motion"), ("<ButtonPress>", "press"), ("<ButtonRelease>", "release")):
            window.bind(sequence, lambda e, k=kind: session.on_pointer(e, k))

        # Sizes follow the menu font, so they grow with Larger text.
        font = tkfont.nametofont("TkMenuFont", root=window)
        line = font.metrics("linespace")
        row_height = line + 2 * max(3, round(line * 0.3))
        separator_height = max(7, round(line * 0.6))
        pad = max(8, round(line * 0.6))
        mark = max(9, round(line * 0.62))
        self.edge = 1 + max(3, round(line * 0.25))  # the border plus the space above the first item
        items = menu.items
        ticks = any(item.kind == "radio" for item in items)
        cascades = any(item.kind == "cascade" for item in items)
        label_width = max((font.measure(item.label) for item in items if item.selectable), default=0)
        accel_width = max((font.measure(item.accelerator) for item in items if item.accelerator), default=0)
        label_x = 1 + pad + (mark + pad // 2 if ticks else 0)
        # Room on the right for the submenu marker; a menu without shortcuts gets extra space after its labels.
        right_space = pad + (mark + pad // 2 if cascades else 0 if accel_width else pad)
        self.width = max(label_x + label_width + (2 * line + accel_width if accel_width else 0) + right_space + 1,
                         9 * line)
        self.rows: list[tuple[int, int]] = []
        y = self.edge
        for item in items:
            height = row_height if item.selectable else separator_height
            self.rows.append((y, y + height))
            y += height
        self.height = y + self.edge

        canvas.configure(width=self.width, height=self.height, background=p.surface)
        self.border = canvas.create_rectangle(0, 0, self.width - 1, self.height - 1, outline=p.border, fill=p.surface)
        tick = (_mark(window, "tick", mark, p.surface, p.text), _mark(window, "tick", mark, p.select_bg, p.select_fg))
        more = (_mark(window, "more", mark, p.surface, p.text), _mark(window, "more", mark, p.select_bg, p.select_fg))
        self.parts: dict[int, tuple[int, int, int | None, list[tuple[int, tuple[tk.PhotoImage, tk.PhotoImage]]]]] = {}
        for index, (item, (top, bottom)) in enumerate(zip(items, self.rows)):
            middle = (top + bottom) // 2
            if not item.selectable:
                canvas.create_line(1 + pad // 2, middle, self.width - 1 - pad // 2, middle, fill=p.border)
                continue
            back = canvas.create_rectangle(1, top, self.width - 1, bottom, width=0, fill=p.surface)
            label = canvas.create_text(label_x, middle, text=item.label, anchor="w", font="TkMenuFont", fill=p.text)
            accel = None
            if item.accelerator:
                accel = canvas.create_text(self.width - 1 - right_space, middle, text=item.accelerator, anchor="e",
                                           font="TkMenuFont", fill=p.muted)
            marks = []
            if item.checked:
                marks.append((canvas.create_image(1 + pad, middle, image=tick[0], anchor="w"), tick))
            if item.kind == "cascade":
                marks.append((canvas.create_image(self.width - 1 - pad, middle, image=more[0], anchor="e"), more))
            self.parts[index] = (back, label, accel, marks)

    # ---------------------------------------------------------------- items
    def item_at(self, x: int, y: int) -> int | None:
        """The selectable item at x, y (relative to the menu), if any."""
        if not 0 <= x < self.width:
            return None
        for index, (top, bottom) in enumerate(self.rows):
            if top <= y < bottom:
                return index if self.menu.items[index].selectable else None
        return None

    def contains(self, x: int, y: int) -> bool:
        return self.x <= x < self.x + self.width and self.y <= y < self.y + self.height

    def selectable(self) -> list[int]:
        return [i for i, item in enumerate(self.menu.items) if item.selectable]

    def first(self) -> int | None:
        return next(iter(self.selectable()), None)

    def last(self) -> int | None:
        return next(reversed(self.selectable()), None)

    def step(self, direction: int) -> int | None:
        choices = self.selectable()
        if not choices:
            return None
        if self.active not in choices:
            return choices[0] if direction > 0 else choices[-1]
        return choices[(choices.index(self.active) + direction) % len(choices)]

    def active_item(self) -> MenuItem | None:
        return self.menu.items[self.active] if self.active is not None else None

    def activate(self, index: int | None) -> None:
        if index == self.active:
            return
        p = self.palette
        for i, on in ((self.active, False), (index, True)):
            if i is None or i not in self.parts:
                continue
            back, label, accel, marks = self.parts[i]
            self.canvas.itemconfigure(back, fill=p.select_bg if on else p.surface)
            self.canvas.itemconfigure(label, fill=p.select_fg if on else p.text)
            if accel is not None:
                self.canvas.itemconfigure(accel, fill=p.select_fg if on else p.muted)
            for image_item, images in marks:
                self.canvas.itemconfigure(image_item, image=images[1 if on else 0])
        self.active = index

    # --------------------------------------------------------------- window
    def show(self, x: int, y: int) -> None:
        self.x, self.y = x, y
        self.window.geometry(f"{self.width}x{self.height}+{x}+{y}")
        self.window.deiconify()
        self.window.lift()

    def destroy(self) -> None:
        for step in (self.window.grab_release, self.window.destroy):
            try:
                step()
            except tk.TclError:
                pass


class _Session:
    """The menus open at one time: one menu, plus the submenus opened from it."""

    current: _Session | None = None

    def __init__(self, owner: tk.Misc, bar: MenuBar | None = None):
        if _Session.current is not None:
            _Session.current.close(restore_focus=False)
        _Session.current = self
        self.owner = owner
        self.bar = bar
        self.bar_label: str | None = None
        self.levels: list[_Popup] = []
        self.armed = False  # set once the pointer has been over an item, so the opening click can't choose one
        self.closed = False
        self._timer: str | None = None
        self._jobs: set[str] = set()
        try:
            self.previous_focus = owner.focus_get()
        except (KeyError, tk.TclError):
            self.previous_focus = None

    # --------------------------------------------------------------- opening
    def open_at(self, menu: Menu, x: int, y: int) -> None:
        popup = _Popup(self, menu, self.owner)
        popup.show(*_fit(x, y, popup.width, popup.height, _work_area(self.owner, x, y),
                         x - popup.width, y - popup.height))
        self._start(popup)

    def open_bar(self, label: str, keyboard: bool) -> None:
        old = self.levels[0] if self.levels else None
        self._cancel_timer()
        button, menu = self.bar.menus[label]
        popup = _Popup(self, menu, self.bar)
        bx, by, bh = button.winfo_rootx(), button.winfo_rooty(), button.winfo_height()
        popup.show(*_fit(bx, by + bh, popup.width, popup.height, _work_area(button, bx, by), None, by - popup.height))
        self.bar_label = label
        self._start(popup)
        if old is not None:
            old.destroy()
        self.bar.show_open(label)
        if keyboard:
            popup.activate(popup.first())

    def _start(self, popup: _Popup) -> None:
        self.levels = [popup]
        window = popup.window
        window.bind("<KeyPress>", self.on_key)
        window.bind("<Alt-KeyPress>", self.on_alt_key)
        window.bind("<KeyRelease>", lambda _e: "break")  # keeps Windows' Alt-key menu handling out
        window.bind("<FocusOut>", lambda _e: self._after(30, self._check_focus))
        window.bind("<Destroy>", lambda e: self._on_destroy(e, popup))
        self._grab(popup, tries=10)
        _take_focus(popup.canvas)

    def _grab(self, popup: _Popup, tries: int) -> None:
        if self.closed or not self.levels or self.levels[0] is not popup:
            return
        try:
            popup.window.update_idletasks()
            popup.window.grab_set()  # pointer events outside the menus now come to the menu
        except tk.TclError:
            if tries:
                self._after(20, lambda: self._grab(popup, tries - 1))

    def _open_child(self, popup: _Popup, index: int, keyboard: bool) -> None:
        self._cancel_timer()  # a pending hover timer must not undo this
        if self.closed or popup not in self.levels:
            return
        if popup.child is not None and popup.child_index == index:
            if keyboard:
                popup.child.activate(popup.child.first())
            return
        self._close_below(popup)
        child = _Popup(self, popup.menu.items[index].submenu, popup.window)
        top = popup.rows[index][0]
        x, y = popup.x + popup.width - 1, popup.y + top - child.edge  # first items side by side
        child.show(*_fit(x, y, child.width, child.height, _work_area(popup.window, x, y),
                         popup.x - child.width + 1, None))
        popup.child, popup.child_index = child, index
        popup.activate(index)
        self.levels.append(child)
        if keyboard:
            child.activate(child.first())

    def _close_below(self, popup: _Popup) -> None:
        self._cancel_timer()
        if popup not in self.levels:
            return
        if popup.child is not None:
            popup.child.destroy()  # its own submenus are its child windows
        self.levels = self.levels[:self.levels.index(popup) + 1]
        popup.child = popup.child_index = None

    # --------------------------------------------------------------- closing
    def close(self, restore_focus: bool = True) -> None:
        if self.closed:
            return
        self.closed = True
        if _Session.current is self:
            _Session.current = None
        for job in self._jobs:
            try:
                self.owner.after_cancel(job)
            except tk.TclError:
                pass
        self._jobs.clear()
        levels, self.levels = self.levels, []
        if levels:
            levels[0].destroy()
        if self.bar is not None:
            self.bar.show_open(None)
        if restore_focus and self.previous_focus is not None:
            try:
                if self.previous_focus.winfo_exists():
                    self.previous_focus.focus_set()
            except tk.TclError:
                pass

    def invoke(self, item: MenuItem) -> None:
        self.close()
        if item.kind == "radio" and item.variable is not None:
            item.variable.set(item.value)
        if item.command is not None:
            item.command()

    def _on_destroy(self, event, popup: _Popup) -> None:
        # The window went away without close(), e.g. because the vault locked and the main window was rebuilt.
        if str(event.widget) == str(popup.window) and self.levels and self.levels[0] is popup:
            self.close(restore_focus=False)

    def _check_focus(self) -> None:
        """Close when another window (of this app or another one) got the focus."""
        if self.closed or not self.levels:
            return
        try:
            focus = self.owner.focus_get()
        except (KeyError, tk.TclError):
            focus = None
        root, name = str(self.levels[0].window), str(focus) if focus is not None else ""
        if name != root and not name.startswith(root + "."):
            self.close(restore_focus=False)

    # ---------------------------------------------------------------- timers
    def _after(self, ms: int, callback: Callable[[], None]) -> str | None:
        if self.closed:
            return None
        job = None

        def run():
            self._jobs.discard(job)
            if not self.closed:
                callback()

        try:
            job = self.owner.after(ms, run)
        except tk.TclError:
            return None
        self._jobs.add(job)
        return job

    def _cancel_timer(self) -> None:
        if self._timer is not None:
            self._jobs.discard(self._timer)
            try:
                self.owner.after_cancel(self._timer)
            except tk.TclError:
                pass
            self._timer = None

    # ----------------------------------------------------------------- input
    def on_pointer(self, event, kind: str) -> None:
        """Motion, press or release anywhere: the grab sends events from outside the menus here too."""
        if self.closed or not self.levels:
            return
        x, y = event.x_root, event.y_root
        for popup in reversed(self.levels):
            if popup.contains(x, y):
                self._pointer_in(popup, popup.item_at(x - popup.x, y - popup.y), kind)
                return
        label = self.bar.label_at(x, y) if self.bar is not None else None
        if label is not None:
            if kind == "press" and label == self.bar_label:
                self.close()  # a second click on the open menu's name closes it
            elif kind in ("motion", "press") and label != self.bar_label:
                self.open_bar(label, keyboard=False)
            return
        if kind == "press":
            self.close()  # a click outside only closes the menus
        elif kind == "motion" and self.levels[-1].child is None:
            self.levels[-1].activate(None)

    def _pointer_in(self, popup: _Popup, index: int | None, kind: str) -> None:
        item = popup.menu.items[index] if index is not None else None
        if kind == "motion":
            self._hover(popup, index)
        elif kind == "press":
            self.armed = True
            if item is not None and item.kind == "cascade":
                self._open_child(popup, index, keyboard=False)
            elif index is not None:
                popup.activate(index)
        elif kind == "release" and item is not None and self.armed:
            if item.kind == "cascade":
                self._open_child(popup, index, keyboard=False)
            else:
                self.invoke(item)

    def _hover(self, popup: _Popup, index: int | None) -> None:
        if index is None:
            if popup.child is None:
                popup.activate(None)
            return
        self.armed = True
        level = self.levels.index(popup)
        if level > 0:
            parent = self.levels[level - 1]
            if parent.active != parent.child_index:  # back in the submenu: keep it open after all
                self._cancel_timer()
                parent.activate(parent.child_index)
        if index == popup.active:
            return
        popup.activate(index)
        self._cancel_timer()
        item = popup.menu.items[index]
        if item.kind == "cascade" and popup.child_index != index:
            self._timer = self._after(HOVER_DELAY_MS, lambda: self._open_child(popup, index, keyboard=False))
        elif item.kind != "cascade" and popup.child is not None:
            self._timer = self._after(HOVER_DELAY_MS, lambda: self._close_below(popup))

    def on_key(self, event) -> str | None:
        if self.closed or not self.levels:
            return "break"
        deepest = self.levels[-1]
        key = event.keysym
        item = deepest.active_item()
        if key in ("Down", "Up"):
            deepest.activate(deepest.step(1 if key == "Down" else -1))
        elif key in ("Home", "End"):
            deepest.activate(deepest.first() if key == "Home" else deepest.last())
        elif key == "Right":
            if item is not None and item.kind == "cascade":
                self._open_child(deepest, deepest.active, keyboard=True)
            elif self.bar is not None:
                self._step_bar(1)
        elif key == "Left":
            if len(self.levels) > 1:
                self._close_below(self.levels[-2])
            elif self.bar is not None:
                self._step_bar(-1)
        elif key in ("Return", "KP_Enter", "space"):
            if item is not None and item.kind == "cascade":
                self._open_child(deepest, deepest.active, keyboard=True)
            elif item is not None:
                self.invoke(item)
        elif key == "Escape":
            if len(self.levels) > 1:
                self._close_below(self.levels[-2])
            else:
                self.close()
        elif key == "F10":
            self.close()
            return "break"
        elif key in ("Alt_L", "Alt_R"):
            return "break"  # keeps Windows' Alt-key menu handling out
        return None  # lets the app see the key press, so it counts as activity for the auto-lock

    def on_alt_key(self, event) -> str:
        """Alt+letter while a menu is open opens that menu instead."""
        if not self.closed and self.bar is not None:
            label = self.bar.label_for_key(event.keysym)
            if label is not None and label != self.bar_label:
                self.open_bar(label, keyboard=True)
        return "break"

    def _step_bar(self, direction: int) -> None:
        labels = list(self.bar.menus)
        self.open_bar(labels[(labels.index(self.bar_label) + direction) % len(labels)], keyboard=True)
