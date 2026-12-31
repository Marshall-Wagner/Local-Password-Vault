"""Closing a test's Tk window without leaving timers behind."""

import tkinter as tk


def destroy_root(root: tk.Tk) -> None:
    """Cancel the window's pending timers, then destroy it.

    Tk's event loop is shared by every window in the process, so a timer left by one test (the app's auto-lock
    tick, a dialog's countdown) would otherwise fire during a later test and print "invalid command name".
    """
    for job in root.tk.splitlist(root.tk.call("after", "info")):
        root.tk.call("after", "cancel", job)
    root.destroy()
