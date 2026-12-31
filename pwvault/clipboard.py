"""Clipboard handling for secrets.

On Windows, copied passwords are flagged so they are **excluded from the
Win+V clipboard history and cloud clipboard sync**. On Linux they carry the
hint KDE's clipboard history (and clipboard managers that follow it) use to
leave passwords out. Either way they are cleared automatically after a timeout
(only if the clipboard still holds what we put there - we never wipe something
you copied afterwards).
"""

from __future__ import annotations

import hashlib
import struct
import sys
import time
import tkinter as tk

_WINDOWS = sys.platform == "win32"

if _WINDOWS:
    import ctypes
    from ctypes import wintypes

    _user32 = ctypes.WinDLL("user32", use_last_error=True)
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    _user32.OpenClipboard.argtypes = [wintypes.HWND]
    _user32.OpenClipboard.restype = wintypes.BOOL
    _user32.CloseClipboard.argtypes = []
    _user32.CloseClipboard.restype = wintypes.BOOL
    _user32.EmptyClipboard.argtypes = []
    _user32.EmptyClipboard.restype = wintypes.BOOL
    _user32.SetClipboardData.argtypes = [wintypes.UINT, wintypes.HANDLE]
    _user32.SetClipboardData.restype = wintypes.HANDLE
    _user32.GetClipboardData.argtypes = [wintypes.UINT]
    _user32.GetClipboardData.restype = wintypes.HANDLE
    _user32.IsClipboardFormatAvailable.argtypes = [wintypes.UINT]
    _user32.IsClipboardFormatAvailable.restype = wintypes.BOOL
    _user32.RegisterClipboardFormatW.argtypes = [wintypes.LPCWSTR]
    _user32.RegisterClipboardFormatW.restype = wintypes.UINT
    _user32.GetClipboardSequenceNumber.argtypes = []
    _user32.GetClipboardSequenceNumber.restype = wintypes.DWORD
    _kernel32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
    _kernel32.GlobalAlloc.restype = wintypes.HGLOBAL
    _kernel32.GlobalLock.argtypes = [wintypes.HGLOBAL]
    _kernel32.GlobalLock.restype = wintypes.LPVOID
    _kernel32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
    _kernel32.GlobalUnlock.restype = wintypes.BOOL
    _kernel32.GlobalFree.argtypes = [wintypes.HGLOBAL]
    _kernel32.GlobalFree.restype = wintypes.HGLOBAL
    _user32.CreateWindowExW.argtypes = [wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
                                        ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, wintypes.HWND,
                                        wintypes.HMENU, wintypes.HINSTANCE, wintypes.LPVOID]
    _user32.CreateWindowExW.restype = wintypes.HWND

    _CF_UNICODETEXT = 13
    _GMEM_MOVEABLE = 0x0002
    _HWND_MESSAGE = wintypes.HWND(-3)
    _owner_hwnd = None
    _PRIVACY_FORMATS = (
        "ExcludeClipboardContentFromMonitorProcessing",  # clipboard managers/monitors
        "CanIncludeInClipboardHistory",  # Win+V history
        "CanUploadToCloudClipboard",  # cross-device sync
    )

    def _owner() -> int | None:
        """A hidden message-only window to own the clipboard (Windows requires an owner
        for reliable SetClipboardData). Created on first use - i.e. on the Tk thread,
        whose event loop services its messages."""
        global _owner_hwnd
        if not _owner_hwnd:
            _owner_hwnd = _user32.CreateWindowExW(0, "STATIC", None, 0, 0, 0, 0, 0, _HWND_MESSAGE,
                                                  None, None, None)
        return _owner_hwnd

    def _open() -> None:
        owner = _owner()
        for _ in range(50):
            if _user32.OpenClipboard(owner):
                return
            time.sleep(0.02)
        raise OSError("The clipboard is in use by another application")

    def _set_data(fmt: int, data: bytes) -> None:
        handle = _kernel32.GlobalAlloc(_GMEM_MOVEABLE, len(data))
        if not handle:
            raise ctypes.WinError(ctypes.get_last_error())
        pointer = _kernel32.GlobalLock(handle)
        if not pointer:
            _kernel32.GlobalFree(handle)
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            ctypes.memmove(pointer, data, len(data))
        finally:
            _kernel32.GlobalUnlock(handle)
        if not _user32.SetClipboardData(fmt, handle):
            _kernel32.GlobalFree(handle)
            raise ctypes.WinError(ctypes.get_last_error())

    def win_set_text(text: str, private: bool = True) -> int:
        """Put ``text`` on the clipboard. Returns the clipboard sequence number afterwards."""
        _open()
        try:
            _user32.EmptyClipboard()
            _set_data(_CF_UNICODETEXT, (text + "\0").encode("utf-16-le"))
            if private:
                zero = struct.pack("<I", 0)
                for name in _PRIVACY_FORMATS:
                    fmt = _user32.RegisterClipboardFormatW(name)
                    if fmt:
                        _set_data(fmt, zero)
        finally:
            _user32.CloseClipboard()
        return _user32.GetClipboardSequenceNumber()

    def win_get_text() -> str | None:
        if not _user32.IsClipboardFormatAvailable(_CF_UNICODETEXT):
            return None
        _open()
        try:
            handle = _user32.GetClipboardData(_CF_UNICODETEXT)
            if not handle:
                return None
            pointer = _kernel32.GlobalLock(handle)
            if not pointer:
                return None
            try:
                return ctypes.wstring_at(pointer)
            finally:
                _kernel32.GlobalUnlock(handle)
        finally:
            _user32.CloseClipboard()

    def win_clear() -> None:
        _open()
        try:
            _user32.EmptyClipboard()
        finally:
            _user32.CloseClipboard()

    def win_sequence() -> int:
        return _user32.GetClipboardSequenceNumber()


def _digest(text: str) -> bytes:
    return hashlib.sha256(text.encode("utf-8")).digest()


def tk_copy_secret(root: tk.Misc, text: str) -> None:
    """Copy with Tk (used on Linux): the text, plus the "x-kde-passwordManagerHint: secret" marker."""
    root.clipboard_clear()
    root.clipboard_append(text)
    try:
        root.clipboard_append("secret", type="x-kde-passwordManagerHint")
    except tk.TclError:
        pass


class SecureClipboard:
    """Copies secrets and clears them again after ``clear_after`` seconds."""

    def __init__(self, root: tk.Misc):
        self.root = root
        self._job: str | None = None
        self._sequence: int | None = None
        self._digest: bytes | None = None

    def copy(self, text: str, clear_after: float) -> None:
        self._cancel_timer()
        self._digest = _digest(text)
        self._sequence = None
        if _WINDOWS:
            try:
                self._sequence = win_set_text(text)
            except OSError:
                self._tk_copy(text)
        else:
            self._tk_copy(text)
        if clear_after and clear_after > 0:
            self._job = self.root.after(int(clear_after * 1000), self.clear_if_ours)

    def _tk_copy(self, text: str) -> None:
        tk_copy_secret(self.root, text)

    def _current_text(self) -> str | None:
        try:
            return win_get_text() if _WINDOWS else self.root.clipboard_get()
        except (OSError, tk.TclError):
            return None

    def clear_if_ours(self) -> None:
        """Empty the clipboard if it still contains the secret we copied."""
        self._cancel_timer()
        if self._digest is None:
            return
        try:
            ours = (self._sequence is not None and win_sequence() == self._sequence) or (
                (current := self._current_text()) is not None and _digest(current) == self._digest)
            if ours:
                if _WINDOWS:
                    win_clear()
                else:
                    self.root.clipboard_clear()
        except (OSError, tk.TclError):
            pass
        finally:
            self._digest = None
            self._sequence = None

    def _cancel_timer(self) -> None:
        if self._job is not None:
            try:
                self.root.after_cancel(self._job)
            except tk.TclError:
                pass
            self._job = None
