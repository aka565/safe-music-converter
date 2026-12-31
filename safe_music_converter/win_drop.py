"""Minimal pure-stdlib Windows WM_DROPFILES hook for tkinter windows.

Uses standard Windows shell32/user32 APIs via ctypes without third-party
extensions. Automatically degrades gracefully if unsupported.
"""

from __future__ import annotations

import ctypes
import sys
from ctypes import wintypes
from pathlib import Path
from typing import Callable

_GWLP_WNDPROC = -4
_WM_DROPFILES = 0x0233
_WM_DESTROY = 0x0002


def enable_window_file_drop(root, on_files: Callable[[list[Path]], None]) -> bool:
    """Attach native Windows Explorer drag-and-drop to a tkinter Tk root window.

    Returns True if installed successfully, False otherwise.
    """
    if sys.platform != "win32":
        return False

    try:
        user32 = ctypes.windll.user32
        shell32 = ctypes.windll.shell32

        LRESULT = ctypes.c_ssize_t
        WNDPROC = ctypes.WINFUNCTYPE(
            LRESULT,
            wintypes.HWND,
            wintypes.UINT,
            wintypes.WPARAM,
            wintypes.LPARAM,
        )

        is_64bit = ctypes.sizeof(ctypes.c_void_p) == 8
        set_wnd_long = user32.SetWindowLongPtrW if is_64bit else user32.SetWindowLongW
        set_wnd_long.argtypes = [wintypes.HWND, ctypes.c_int, ctypes.c_void_p]
        set_wnd_long.restype = ctypes.c_void_p

        user32.CallWindowProcW.argtypes = [
            ctypes.c_void_p,
            wintypes.HWND,
            wintypes.UINT,
            wintypes.WPARAM,
            wintypes.LPARAM,
        ]
        user32.CallWindowProcW.restype = LRESULT

        user32.GetParent.argtypes = [wintypes.HWND]
        user32.GetParent.restype = wintypes.HWND

        shell32.DragAcceptFiles.argtypes = [wintypes.HWND, wintypes.BOOL]
        shell32.DragAcceptFiles.restype = None

        shell32.DragQueryFileW.argtypes = [
            ctypes.c_void_p,
            wintypes.UINT,
            wintypes.LPWSTR,
            wintypes.UINT,
        ]
        shell32.DragQueryFileW.restype = wintypes.UINT

        shell32.DragFinish.argtypes = [ctypes.c_void_p]
        shell32.DragFinish.restype = None

        root.update_idletasks()
        inner_hwnd = root.winfo_id()
        top_hwnd = user32.GetParent(inner_hwnd) or inner_hwnd
        if not top_hwnd:
            return False

        old_proc_holder: list[int | None] = [None]

        def _wnd_proc(hwnd, msg, wparam, lparam):
            if msg == _WM_DROPFILES:
                hdrop = ctypes.c_void_p(wparam)
                dropped: list[Path] = []
                try:
                    count = shell32.DragQueryFileW(hdrop, 0xFFFFFFFF, None, 0)
                    for idx in range(count):
                        length = shell32.DragQueryFileW(hdrop, idx, None, 0)
                        if length > 0:
                            buf = ctypes.create_unicode_buffer(length + 1)
                            shell32.DragQueryFileW(hdrop, idx, buf, length + 1)
                            dropped.append(Path(buf.value))
                finally:
                    shell32.DragFinish(hdrop)
                if dropped:
                    root.after(0, lambda paths=dropped: on_files(paths))
                return 0

            old_proc = old_proc_holder[0]
            if msg == _WM_DESTROY and old_proc:
                set_wnd_long(hwnd, _GWLP_WNDPROC, old_proc)
                old_proc_holder[0] = None

            if old_proc:
                return user32.CallWindowProcW(old_proc, hwnd, msg, wparam, lparam)
            return 0

        proc_cb = WNDPROC(_wnd_proc)
        proc_ptr = ctypes.cast(proc_cb, ctypes.c_void_p).value
        prev_proc = set_wnd_long(top_hwnd, _GWLP_WNDPROC, proc_ptr)
        if not prev_proc:
            return False

        old_proc_holder[0] = prev_proc
        shell32.DragAcceptFiles(top_hwnd, True)

        # Keep strong references alive on root for the full window lifetime
        root._win_drop_proc_ref = proc_cb
        root._win_drop_old_proc = prev_proc
        root._win_drop_hwnd = top_hwnd
        return True
    except Exception:
        return False
