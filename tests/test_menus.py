"""The app-drawn menus: keyboard, mouse, submenus, ticks, theme colours and keeping them on the screen."""

import tempfile
import time
import tkinter as tk
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from pwvault import appconfig
from pwvault.gui import menus, theme
from pwvault.models import Entry
from pwvault.storage import Vault
from tests.tk_cleanup import destroy_root

FAST_KDF = {"memory_cost": 1024, "iterations": 1, "lanes": 1}


def key(name: str) -> SimpleNamespace:
    return SimpleNamespace(keysym=name)


class MenuTestCase(unittest.TestCase):
    def setUp(self):
        # Focus inside this app only: never take the keyboard from whatever else is on the screen.
        patcher = mock.patch.object(menus, "_take_focus", lambda widget: widget.focus_set())
        patcher.start()
        self.addCleanup(patcher.stop)
        self.root = tk.Tk()
        self.root.withdraw()
        self.addCleanup(self._destroy_root)
        theme.apply(self.root, theme.Appearance(theme="dark"))

    def _destroy_root(self):
        if menus._Session.current is not None:
            menus._Session.current.close(restore_focus=False)
        destroy_root(self.root)

    def session(self) -> menus._Session:
        session = menus._Session.current
        self.assertIsNotNone(session)
        self.assertFalse(session.closed)
        return session

    def point(self, popup, index: int) -> SimpleNamespace:
        top, bottom = popup.rows[index]
        return SimpleNamespace(x_root=popup.x + popup.width // 2, y_root=popup.y + (top + bottom) // 2)

    def labels(self, popup) -> list[str]:
        return [item.label for item in popup.menu.items]


class StandaloneMenuTests(MenuTestCase):
    def setUp(self):
        super().setUp()
        self.calls = []
        self.choice = tk.StringVar(self.root, value="b")
        self.bar = menus.MenuBar(self.root)
        self.bar.pack(fill="x")
        file_menu = self.bar.add("File")
        file_menu.add_command(label="Open...", command=lambda: self.calls.append("open"), accelerator="Ctrl+O")
        file_menu.add_command(label="Save", command=lambda: self.calls.append("save"))
        file_menu.add_separator()
        file_menu.add_command(label="Exit", command=lambda: self.calls.append("exit"))
        view = self.bar.add("View")
        options = self.bar.submenu(view)
        for value in ("a", "b", "c"):
            options.add_radiobutton(label=f"Option {value}", value=value, variable=self.choice,
                                    command=lambda v=value: self.calls.append(f"pick {v}"))
        view.add_cascade(label="Options", menu=options)
        view.add_command(label="Refresh", command=lambda: self.calls.append("refresh"))
        self.bar.add("Help").add_command(label="About", command=lambda: self.calls.append("about"))
        # A real (but invisible) window: a hidden one gives its widgets a placeholder size of 1 pixel.
        self.root.attributes("-alpha", 0.0)
        self.root.geometry("+40+40")
        self.root.deiconify()
        self.root.update()

    # ------------------------------------------------------------- keyboard
    def test_keyboard_moves_skips_separators_and_chooses(self):
        self.bar.post("File")
        session = self.session()
        popup = session.levels[0]
        self.root.update()
        self.assertTrue(popup.window.winfo_ismapped())
        self.assertEqual(str(self.root.grab_current()), str(popup.window))  # clicks outside come to the menu
        self.assertEqual(popup.active, 0)  # opened from the keyboard: the first item is highlighted
        session.on_key(key("Down"))
        session.on_key(key("Down"))
        self.assertEqual(popup.menu.items[popup.active].label, "Exit")  # the separator was skipped
        session.on_key(key("Down"))
        self.assertEqual(popup.active, 0)  # wraps around
        session.on_key(key("End"))
        self.assertEqual(popup.active, 3)
        session.on_key(key("Home"))
        session.on_key(key("Down"))
        session.on_key(key("Return"))
        self.assertEqual(self.calls, ["save"])
        self.assertTrue(session.closed)
        self.assertIsNone(menus._Session.current)
        self.assertFalse(popup.window.winfo_exists())

    def test_arrow_keys_count_as_activity_but_alt_is_kept_from_windows(self):
        self.bar.post("File")
        session = self.session()
        self.assertIsNone(session.on_key(key("Down")))  # reaches the auto-lock's activity binding
        self.assertEqual(session.on_key(key("Alt_L")), "break")
        window = session.levels[0].window
        self.assertTrue(window.bind("<KeyPress>") and window.bind("<Alt-KeyPress>") and window.bind("<KeyRelease>"))

    def test_left_right_switch_menus_and_open_submenus(self):
        self.bar.post("File")
        session = self.session()
        session.on_key(key("Right"))
        self.assertEqual(session.bar_label, "View")
        view = session.levels[0]
        self.assertEqual(view.active, 0)  # "Options", a submenu
        session.on_key(key("Right"))  # opens the submenu, first item highlighted
        self.assertEqual(len(session.levels), 2)
        self.assertEqual(session.levels[1].active, 0)
        session.on_key(key("Left"))  # back to the View menu, still open
        self.assertEqual(len(session.levels), 1)
        self.assertEqual(session.bar_label, "View")
        session.on_key(key("Left"))
        self.assertEqual(session.bar_label, "File")
        session.on_key(key("Left"))
        self.assertEqual(session.bar_label, "Help")  # wraps around
        self.assertTrue(self.bar.menus["Help"][0].instate(["pressed"]))
        self.assertFalse(self.bar.menus["File"][0].instate(["pressed"]))
        session.on_key(key("Escape"))
        self.assertTrue(session.closed)
        self.assertFalse(self.bar.menus["Help"][0].instate(["pressed"]))

    def test_escape_closes_the_submenu_first(self):
        self.bar.post("View")
        session = self.session()
        session.on_key(key("Return"))
        self.assertEqual(len(session.levels), 2)
        session.on_key(key("Escape"))
        self.assertEqual(len(session.levels), 1)
        self.assertFalse(session.closed)
        session.on_key(key("Escape"))
        self.assertTrue(session.closed)

    def test_alt_letter_switches_while_open(self):
        self.bar.post("File")
        session = self.session()
        self.assertEqual(session.on_alt_key(key("h")), "break")
        self.assertEqual(session.bar_label, "Help")
        self.assertEqual(session.on_alt_key(key("q")), "break")  # no such menu: nothing changes
        self.assertEqual(session.bar_label, "Help")

    # ---------------------------------------------------------------- ticks
    def test_radio_items_show_one_tick_and_choosing_sets_the_value(self):
        self.bar.post("View")
        session = self.session()
        session.on_key(key("Right"))
        submenu = session.levels[1]
        self.assertEqual(self.labels(submenu), ["Option a", "Option b", "Option c"])
        ticks = [i for i, parts in submenu.parts.items() if parts[3]]
        self.assertEqual(ticks, [1])  # only the chosen value, "b"
        session.on_key(key("Down"))
        session.on_key(key("Down"))
        session.on_key(key("space"))
        self.assertEqual(self.choice.get(), "c")
        self.assertEqual(self.calls, ["pick c"])

    def test_submenu_marker_and_shortcut_text(self):
        self.bar.post("View")
        popup = self.session().levels[0]
        self.assertEqual(len(popup.parts[0][3]), 1)  # the submenu marker on "Options"
        self.assertEqual(popup.parts[1][3], [])
        self.bar.post("File")
        popup = self.session().levels[0]
        accel = popup.parts[0][2]
        self.assertEqual(popup.canvas.itemcget(accel, "text"), "Ctrl+O")
        self.assertIsNone(popup.parts[1][2])
        label = popup.parts[0][1]
        self.assertEqual(popup.canvas.itemcget(label, "font"), "TkMenuFont")  # follows the chosen font and size
        self.assertLess(popup.canvas.bbox(label)[2], popup.canvas.bbox(accel)[0])  # no overlap

    # ---------------------------------------------------------------- mouse
    def test_hover_highlights_and_release_chooses(self):
        p = theme.palette()
        self.bar._open("File", keyboard=False)
        session = self.session()
        popup = session.levels[0]
        self.assertIsNone(popup.active)  # opened with the mouse: nothing highlighted yet
        session.on_pointer(self.point(popup, 1), "release")
        self.assertEqual(self.calls, [])  # a release before the pointer reached an item chooses nothing
        session.on_pointer(self.point(popup, 1), "motion")
        self.assertEqual(popup.active, 1)
        back, label, _accel, _marks = popup.parts[1]
        self.assertEqual(popup.canvas.itemcget(back, "fill"), p.select_bg)
        self.assertEqual(popup.canvas.itemcget(label, "fill"), p.select_fg)
        session.on_pointer(self.point(popup, 0), "motion")
        self.assertEqual(popup.canvas.itemcget(back, "fill"), p.surface)
        self.assertEqual(popup.canvas.itemcget(label, "fill"), p.text)
        session.on_pointer(self.point(popup, 0), "release")  # press-drag-release from the menu name
        self.assertEqual(self.calls, ["open"])
        self.assertTrue(session.closed)

    def test_separator_and_outside_click_choose_nothing(self):
        self.bar._open("File", keyboard=False)
        session = self.session()
        popup = session.levels[0]
        session.on_pointer(self.point(popup, 2), "motion")  # the separator
        self.assertIsNone(popup.active)
        session.on_pointer(self.point(popup, 2), "release")
        self.assertFalse(session.closed)
        outside = SimpleNamespace(x_root=popup.x + popup.width + 50, y_root=popup.y + popup.height + 50)
        session.on_pointer(outside, "press")
        self.assertTrue(session.closed)
        self.assertEqual(self.calls, [])

    def test_pointing_at_another_menu_name_switches_and_clicking_the_open_one_closes(self):
        self.bar._open("File", keyboard=False)
        session = self.session()
        help_button = self.bar.menus["Help"][0]
        over_help = SimpleNamespace(x_root=help_button.winfo_rootx() + 2, y_root=help_button.winfo_rooty() + 2)
        session.on_pointer(over_help, "motion")
        self.assertEqual(session.bar_label, "Help")
        self.assertIs(menus._Session.current, session)
        session.on_pointer(over_help, "press")
        self.assertTrue(session.closed)

    def test_hovering_a_submenu_item_opens_it_and_moving_away_closes_it(self):
        self.bar._open("View", keyboard=False)
        session = self.session()
        view = session.levels[0]
        session.on_pointer(self.point(view, 0), "motion")
        self.assertEqual(len(session.levels), 1)  # not yet: it waits a moment, like Windows
        self._wait(lambda: len(session.levels) == 2)
        submenu = session.levels[1]
        self.assertGreaterEqual(submenu.x, view.x + view.width - 1)  # beside the menu, not over it
        session.on_pointer(self.point(submenu, 2), "motion")
        session.on_pointer(self.point(submenu, 2), "release")
        self.assertEqual(self.calls, ["pick c"])
        self.bar._open("View", keyboard=False)
        session = self.session()
        view = session.levels[0]
        session._open_child(view, 0, keyboard=False)
        session.on_pointer(self.point(view, 1), "motion")  # "Refresh"
        self._wait(lambda: len(session.levels) == 1)

    def test_clicking_a_submenu_item_opens_it_at_once(self):
        self.bar._open("View", keyboard=False)
        session = self.session()
        session.on_pointer(self.point(session.levels[0], 0), "press")
        self.assertEqual(len(session.levels), 2)

    def _wait(self, condition, seconds: float = 2.0) -> None:
        deadline = time.monotonic() + seconds
        while not condition():
            self.assertLess(time.monotonic(), deadline, "timed out")
            self.root.update()
            time.sleep(0.01)

    # --------------------------------------------------------------- theme
    def test_drawn_in_the_theme_colours_with_a_thin_border(self):
        for name in ("dark", "light", "twilight"):
            theme.apply(self.root, theme.Appearance(theme=name))
            p = theme.palette()
            self.bar.post("File")
            popup = self.session().levels[0]
            self.assertEqual(popup.canvas.itemcget(popup.border, "outline"), p.border)
            self.assertEqual(popup.canvas.itemcget(popup.border, "fill"), p.surface)
            self.assertEqual(float(popup.canvas.itemcget(popup.border, "width")), 1.0)
            back, label, accel, _marks = popup.parts[0]
            self.assertEqual(popup.canvas.itemcget(back, "fill"), p.select_bg)
            self.assertEqual(popup.canvas.itemcget(popup.parts[1][1], "fill"), p.text)
            self.assertEqual(popup.canvas.itemcget(accel, "fill"), p.select_fg)
            self.session().close()

    def test_a_theme_change_closes_an_open_menu(self):
        self.bar.post("File")
        session = self.session()
        theme.apply(self.root, theme.Appearance(theme="light"))
        self.assertTrue(session.closed)

    def test_destroying_the_window_closes_the_menu(self):
        self.bar.post("View")
        session = self.session()
        session.on_key(key("Right"))
        self.bar.destroy()
        self.assertTrue(session.closed)
        self.assertIsNone(menus._Session.current)

    def test_losing_the_focus_closes_the_menu(self):
        self.bar.post("File")
        session = self.session()
        with mock.patch.object(session.owner, "focus_get", return_value=None):
            session._check_focus()
        self.assertTrue(session.closed)

    # ----------------------------------------------------------- placement
    def test_menus_stay_on_the_screen(self):
        area = (0, 0, 1000, 800)
        self.assertEqual(menus._fit(100, 100, 200, 300, area, -100, -200), (100, 100))
        # A right-click near the bottom-right corner opens up and to the left of the pointer.
        self.assertEqual(menus._fit(900, 700, 200, 300, area, 900 - 200, 700 - 300), (700, 400))
        # No room on the other side either: slide in from the edge.
        self.assertEqual(menus._fit(50, 600, 200, 700, area, -150, -100), (50, 100))
        # A drop-down menu at the bottom of the screen opens above its name.
        self.assertEqual(menus._fit(10, 780, 200, 300, area, None, 760 - 300), (10, 460))
        # Other monitors can have negative coordinates.
        self.assertEqual(menus._fit(-500, 100, 200, 300, (-1920, 0, 0, 1080)), (-500, 100))
        self.assertEqual(menus._fit(-100, 100, 200, 300, (-1920, 0, 0, 1080)), (-200, 100))

    def test_work_area_is_a_real_rectangle(self):
        left, top, right, bottom = menus._work_area(self.root, 10, 10)
        self.assertLess(left, right)
        self.assertLess(top, bottom)


class MainWindowMenuTests(MenuTestCase):
    def setUp(self):
        super().setUp()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        patcher = mock.patch.object(appconfig, "CONFIG_PATH", Path(self.tmp.name) / "config.json")
        patcher.start()
        self.addCleanup(patcher.stop)
        from pwvault.gui.app import VaultApp

        self.app = VaultApp(self.root, Path(self.tmp.name) / "v.lpv")
        vault = Vault.create(self.app.vault_path, "a long test master password", kdf_params=FAST_KDF)
        self.entry = Entry(title="Example", username="me", password="Summer2019!")
        vault.add_entry(self.entry)
        self.app.on_unlocked(vault)
        self.main = self.app._frame
        self.root.update_idletasks()

    def test_the_menu_bar_has_every_menu_and_alt_letter_opens_them(self):
        self.assertEqual(list(self.main.menubar.menus), ["File", "Item", "View", "Tools"])
        self.assertEqual(self.main._open_menu("View"), "break")
        session = self.session()
        view = session.levels[0]
        self.assertEqual(self.labels(view)[0], "Theme")
        session.on_key(key("Right"))
        themes = session.levels[1]
        self.assertEqual(self.labels(themes), list(theme.THEME_CHOICES.values()))
        chosen = list(theme.THEME_CHOICES).index(self.app.appearance.theme)
        self.assertEqual([i for i, parts in themes.parts.items() if parts[3]], [chosen])
        session.on_key(key("Escape"))
        session.on_key(key("Escape"))
        file_menu = self.main.menubar.menus["File"][1]
        accelerators = {item.label: item.accelerator for item in file_menu.items if item.selectable}
        self.assertEqual(accelerators["Lock"], "Ctrl+L")
        self.assertEqual(accelerators["Exit"], "")

    def test_choosing_a_theme_from_the_menu_applies_it(self):
        self.main._open_menu("View")
        session = self.session()
        session.on_key(key("Right"))
        themes = session.levels[1]
        target = list(theme.THEME_CHOICES).index("twilight")
        while themes.active != target:
            session.on_key(key("Down"))
        session.on_key(key("Return"))
        self.assertEqual(self.app.appearance.theme, "twilight")
        self.assertEqual(self.main.theme_var.get(), "twilight")

    def test_right_click_menu_on_an_item(self):
        event = SimpleNamespace(x=5, y=5, x_root=300, y_root=200)
        with mock.patch.object(self.main.tree, "identify_row", return_value=self.entry.id):
            self.main._show_context_menu(event)
        self.assertEqual(self.main.tree.selection(), (self.entry.id,))
        session = self.session()
        self.assertIsNone(session.bar)
        popup = session.levels[0]
        self.assertIn("Copy password", self.labels(popup))
        self.assertIn(popup.x, (300, 300 - popup.width))  # at the pointer, or to its left near the screen's edge
        self.assertIn(popup.y, (200, 200 - popup.height))
        self.assertIsNone(popup.active)
        session.on_key(key("Escape"))
        self.assertTrue(session.closed)

    def test_alt_letter_does_nothing_while_locked(self):
        main = self.main
        self.app.lock()
        self.assertIsNone(main._open_menu("File"))
        self.assertIsNone(menus._Session.current)

    def test_locking_while_a_menu_is_open_closes_it(self):
        self.main._open_menu("File")
        session = self.session()
        self.app.lock()
        self.assertTrue(session.closed)


if __name__ == "__main__":
    unittest.main()
