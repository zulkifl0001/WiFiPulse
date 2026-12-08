"""Single-process silent background runner + Win32 System Tray icon for WiFi Pulse."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import os
import sys
import threading
import webbrowser
import winreg
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
os.chdir(BASE_DIR)

# Redirect stdout/stderr BEFORE importing uvicorn/FastAPI (pythonw.exe has None streams)
LOG_PATH = BASE_DIR / "wifi_pulse.log"
if LOG_PATH.exists() and LOG_PATH.stat().st_size > 1_048_576:
    try:
        LOG_PATH.unlink()
    except OSError:
        pass
_log_file = open(LOG_PATH, "a", encoding="utf-8", buffering=1)
sys.stdout = _log_file
sys.stderr = _log_file

import uvicorn  # noqa: E402
from config import settings  # noqa: E402
from server import app, monitor  # noqa: E402

# ---------------------------------------------------------------------------
# Win32 Constants & Structs (x64 safe)
# ---------------------------------------------------------------------------
LRESULT = ctypes.c_ssize_t
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
user32 = ctypes.WinDLL("user32", use_last_error=True)
shell32 = ctypes.WinDLL("shell32", use_last_error=True)

try:
    shell32.SetCurrentProcessExplicitAppUserModelID("WiFiPulse.App")
except Exception:
    pass

WM_NULL = 0x0000
WM_DESTROY = 0x0002
WM_QUERYENDSESSION = 0x0011
WM_ENDSESSION = 0x0016
WM_COMMAND = 0x0111
WM_POWERBROADCAST = 0x0218
PBT_APMSUSPEND = 0x0004
PBT_APMRESUMESUSPEND = 0x0007
PBT_APMRESUMEAUTOMATIC = 0x0012
WM_LBUTTONUP = 0x0202
WM_LBUTTONDBLCLK = 0x0203
WM_RBUTTONUP = 0x0205
WM_APP = 0x8000
WM_TRAYICON = WM_APP + 1
WM_SYNC_ICON = WM_APP + 2

NIM_ADD = 0x00000000
NIM_MODIFY = 0x00000001
NIM_DELETE = 0x00000002
NIF_MESSAGE = 0x00000001
NIF_ICON = 0x00000002
NIF_TIP = 0x00000004

IMAGE_ICON = 1
LR_LOADFROMFILE = 0x00000010
LR_DEFAULTSIZE = 0x00000040

TPM_LEFTALIGN = 0x0000
TPM_BOTTOMALIGN = 0x0020
TPM_RIGHTBUTTON = 0x0002

MF_STRING = 0x00000000
MF_CHECKED = 0x00000008
MF_SEPARATOR = 0x00000800
MFS_DEFAULT = 0x00001000
MIIM_STATE = 0x00000001

ID_OPEN = 1001
ID_TOGGLE = 1002
ID_RESET = 1003
ID_QUIT = 1004
ID_AUTOSTART = 1005

_RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
_RUN_NAME = "WiFiPulse"


def _is_autostart_enabled() -> bool:
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _RUN_KEY, 0, winreg.KEY_READ) as k:
            val, _ = winreg.QueryValueEx(k, _RUN_NAME)
            return bool(val)
    except OSError:
        return False


def _set_autostart(enabled: bool) -> None:
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _RUN_KEY, 0, winreg.KEY_SET_VALUE) as k:
            if enabled:
                launcher_exe = BASE_DIR / "WiFi Pulse.exe"
                if launcher_exe.exists():
                    cmd = f'"{launcher_exe}"'
                else:
                    py_exe = Path(sys.executable)
                    pyw_exe = py_exe.with_name("pythonw.exe")
                    runner = str(pyw_exe if pyw_exe.exists() else py_exe)
                    cmd = f'"{runner}" "{BASE_DIR / "tray_app.py"}"'
                winreg.SetValueEx(k, _RUN_NAME, 0, winreg.REG_SZ, cmd)
            else:
                try:
                    winreg.DeleteValue(k, _RUN_NAME)
                except FileNotFoundError:
                    pass
    except OSError:
        pass

WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)


class WNDCLASSEXW(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.UINT),
        ("style", wintypes.UINT),
        ("lpfnWndProc", WNDPROC),
        ("cbClsExtra", ctypes.c_int),
        ("cbWndExtra", ctypes.c_int),
        ("hInstance", wintypes.HINSTANCE),
        ("hIcon", wintypes.HICON),
        ("hCursor", wintypes.HANDLE),
        ("hbrBackground", wintypes.HBRUSH),
        ("lpszMenuName", wintypes.LPCWSTR),
        ("lpszClassName", wintypes.LPCWSTR),
        ("hIconSm", wintypes.HICON),
    ]


class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class NOTIFYICONDATAW(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("hWnd", wintypes.HWND),
        ("uID", wintypes.UINT),
        ("uFlags", wintypes.UINT),
        ("uCallbackMessage", wintypes.UINT),
        ("hIcon", wintypes.HICON),
        ("szTip", ctypes.c_wchar * 128),
        ("dwState", wintypes.DWORD),
        ("dwStateMask", wintypes.DWORD),
        ("szInfo", ctypes.c_wchar * 256),
        ("uTimeoutOrVersion", wintypes.UINT),
        ("szInfoTitle", ctypes.c_wchar * 64),
        ("dwInfoFlags", wintypes.DWORD),
        ("guidItem", GUID),
        ("hBalloonIcon", wintypes.HICON),
    ]


class MENUITEMINFOW(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.UINT),
        ("fMask", wintypes.UINT),
        ("fType", wintypes.UINT),
        ("fState", wintypes.UINT),
        ("wID", wintypes.UINT),
        ("hSubMenu", wintypes.HMENU),
        ("hbmpChecked", wintypes.HBITMAP),
        ("hbmpUnchecked", wintypes.HBITMAP),
        ("dwItemData", ctypes.c_void_p),
        ("dwTypeData", wintypes.LPWSTR),
        ("cch", wintypes.UINT),
        ("hbmpItem", wintypes.HBITMAP),
    ]


kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
kernel32.GetModuleHandleW.restype = wintypes.HINSTANCE
kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
kernel32.CreateMutexW.restype = wintypes.HANDLE
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.CloseHandle.restype = wintypes.BOOL

user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
user32.DefWindowProcW.restype = LRESULT
user32.RegisterWindowMessageW.argtypes = [wintypes.LPCWSTR]
user32.RegisterWindowMessageW.restype = wintypes.UINT
user32.RegisterClassExW.argtypes = [ctypes.POINTER(WNDCLASSEXW)]
user32.RegisterClassExW.restype = wintypes.ATOM
user32.CreateWindowExW.argtypes = [
    wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
    ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
    wintypes.HWND, wintypes.HMENU, wintypes.HINSTANCE, wintypes.LPVOID,
]
user32.CreateWindowExW.restype = wintypes.HWND
user32.LoadImageW.argtypes = [wintypes.HINSTANCE, wintypes.LPCWSTR, wintypes.UINT, ctypes.c_int, ctypes.c_int, wintypes.UINT]
user32.LoadImageW.restype = wintypes.HANDLE
user32.DestroyIcon.argtypes = [wintypes.HICON]
user32.DestroyIcon.restype = wintypes.BOOL
user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
user32.PostMessageW.restype = wintypes.BOOL
user32.CreatePopupMenu.argtypes = []
user32.CreatePopupMenu.restype = wintypes.HMENU
user32.AppendMenuW.argtypes = [wintypes.HMENU, wintypes.UINT, ctypes.c_size_t, wintypes.LPCWSTR]
user32.AppendMenuW.restype = wintypes.BOOL
user32.DestroyMenu.argtypes = [wintypes.HMENU]
user32.DestroyMenu.restype = wintypes.BOOL
user32.GetCursorPos.argtypes = [ctypes.POINTER(wintypes.POINT)]
user32.GetCursorPos.restype = wintypes.BOOL
user32.SetForegroundWindow.argtypes = [wintypes.HWND]
user32.SetForegroundWindow.restype = wintypes.BOOL
user32.TrackPopupMenu.argtypes = [wintypes.HMENU, wintypes.UINT, ctypes.c_int, ctypes.c_int, ctypes.c_int, wintypes.HWND, ctypes.c_void_p]
user32.TrackPopupMenu.restype = wintypes.BOOL
user32.SetMenuItemInfoW.argtypes = [wintypes.HMENU, wintypes.UINT, wintypes.BOOL, ctypes.POINTER(MENUITEMINFOW)]
user32.SetMenuItemInfoW.restype = wintypes.BOOL
user32.GetMessageW.argtypes = [ctypes.POINTER(wintypes.MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT]
user32.GetMessageW.restype = wintypes.BOOL
user32.TranslateMessage.argtypes = [ctypes.POINTER(wintypes.MSG)]
user32.TranslateMessage.restype = wintypes.BOOL
user32.DispatchMessageW.argtypes = [ctypes.POINTER(wintypes.MSG)]
user32.DispatchMessageW.restype = LRESULT
user32.PostQuitMessage.argtypes = [ctypes.c_int]
user32.PostQuitMessage.restype = None

shell32.Shell_NotifyIconW.argtypes = [wintypes.DWORD, ctypes.POINTER(NOTIFYICONDATAW)]
shell32.Shell_NotifyIconW.restype = wintypes.BOOL


def _ensure_single_instance() -> wintypes.HANDLE | None:
    mutex = kernel32.CreateMutexW(None, False, "Local\\WiFiPulseTraySingleton")
    if ctypes.get_last_error() == 183:  # ERROR_ALREADY_EXISTS
        webbrowser.open(f"http://127.0.0.1:{settings.port}")
        sys.exit(0)
    return mutex


def main() -> None:
    _mutex = _ensure_single_instance()
    dashboard_url = f"http://127.0.0.1:{settings.port}"

    # Start uvicorn in a non-daemon thread so clean shutdown logs out of router
    uvi_config = uvicorn.Config(app, host="0.0.0.0", port=settings.port, log_config=None)
    uvi_server = uvicorn.Server(uvi_config)
    server_thread = threading.Thread(target=uvi_server.run, name="uvicorn-thread", daemon=False)
    server_thread.start()

    hinstance = kernel32.GetModuleHandleW(None)
    icon_active = user32.LoadImageW(None, str(BASE_DIR / "assets" / "wifi_active.ico"), IMAGE_ICON, 0, 0, LR_LOADFROMFILE | LR_DEFAULTSIZE)
    icon_paused = user32.LoadImageW(None, str(BASE_DIR / "assets" / "wifi_paused.ico"), IMAGE_ICON, 0, 0, LR_LOADFROMFILE | LR_DEFAULTSIZE)
    wm_taskbar_created = user32.RegisterWindowMessageW("TaskbarCreated")
    hwnd_holder: list[wintypes.HWND] = []

    def _nid(icon: wintypes.HICON, tip: str) -> NOTIFYICONDATAW:
        nid = NOTIFYICONDATAW()
        nid.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
        nid.hWnd = hwnd_holder[0]
        nid.uID = 1
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP
        nid.uCallbackMessage = WM_TRAYICON
        nid.hIcon = icon
        nid.szTip = tip[:127]
        return nid

    def _update_tray(action: int) -> None:
        if not hwnd_holder:
            return
        paused = monitor.paused
        icon = icon_paused if paused else icon_active
        tip = "WiFi Pulse - Paused" if paused else f"WiFi Pulse - Tracking ({settings.router_host})"
        nid = _nid(icon, tip)
        ok = shell32.Shell_NotifyIconW(action, ctypes.byref(nid))
        if not ok:
            print(f"Shell_NotifyIconW(action={action}) failed: err={ctypes.get_last_error()}", flush=True)

    def _show_menu(hwnd: wintypes.HWND) -> None:
        menu = user32.CreatePopupMenu()
        toggle_label = "Start Tracking" if monitor.paused else "Stop Tracking"
        user32.AppendMenuW(menu, MF_STRING, ID_OPEN, "Open Dashboard")
        mii = MENUITEMINFOW()
        mii.cbSize = ctypes.sizeof(MENUITEMINFOW)
        mii.fMask = MIIM_STATE
        mii.fState = MFS_DEFAULT
        user32.SetMenuItemInfoW(menu, ID_OPEN, False, ctypes.byref(mii))

        user32.AppendMenuW(menu, MF_STRING, ID_TOGGLE, toggle_label)
        user32.AppendMenuW(menu, MF_STRING, ID_RESET, "Reset Session Counters")
        auto_flags = MF_STRING | (MF_CHECKED if _is_autostart_enabled() else 0)
        user32.AppendMenuW(menu, auto_flags, ID_AUTOSTART, "Start with Windows")
        user32.AppendMenuW(menu, MF_SEPARATOR, 0, None)
        user32.AppendMenuW(menu, MF_STRING, ID_QUIT, "Quit WiFi Pulse")

        pt = wintypes.POINT()
        user32.GetCursorPos(ctypes.byref(pt))
        user32.SetForegroundWindow(hwnd)
        user32.TrackPopupMenu(menu, TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RIGHTBUTTON, pt.x, pt.y, 0, hwnd, None)
        user32.PostMessageW(hwnd, WM_NULL, 0, 0)
        user32.DestroyMenu(menu)

    def _revert_dns_bounded(for_sleep: bool) -> None:
        t = threading.Thread(
            target=monitor.revert_router_dns_if_pointing_here,
            args=(for_sleep,),
            daemon=True,
        )
        t.start()
        t.join(timeout=2.5)

    def _wnd_proc(hwnd: wintypes.HWND, msg: int, wparam: int, lparam: int) -> int:
        if msg == wm_taskbar_created:
            _update_tray(NIM_ADD)
            return 0
        if msg == WM_SYNC_ICON:
            _update_tray(NIM_MODIFY)
            return 0
        if msg == WM_POWERBROADCAST:
            if wparam == PBT_APMSUSPEND:
                _revert_dns_bounded(True)
                return 1
            if wparam in (PBT_APMRESUMESUSPEND, PBT_APMRESUMEAUTOMATIC):
                threading.Thread(target=monitor.restore_lan_dns_on_wake, daemon=True).start()
                return 1
        if msg == WM_QUERYENDSESSION:
            _revert_dns_bounded(False)
            return 1
        if msg == WM_ENDSESSION and wparam:
            _revert_dns_bounded(False)
            uvi_server.should_exit = True
            return 0
        if msg == WM_TRAYICON:
            event = lparam & 0xFFFF
            if event in (WM_LBUTTONUP, WM_LBUTTONDBLCLK):
                webbrowser.open(dashboard_url)
            elif event == WM_RBUTTONUP:
                _show_menu(hwnd)
            return 0
        if msg == WM_COMMAND:
            cmd = wparam & 0xFFFF
            if cmd == ID_OPEN:
                webbrowser.open(dashboard_url)
            elif cmd == ID_TOGGLE:
                monitor.set_paused(not monitor.paused)
                _update_tray(NIM_MODIFY)
            elif cmd == ID_RESET:
                monitor.reset_sessions()
            elif cmd == ID_AUTOSTART:
                _set_autostart(not _is_autostart_enabled())
            elif cmd == ID_QUIT:
                _revert_dns_bounded(False)
                nid = NOTIFYICONDATAW()
                nid.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
                nid.hWnd = hwnd
                nid.uID = 1
                shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(nid))
                uvi_server.should_exit = True
                user32.PostQuitMessage(0)
            return 0
        if msg == WM_DESTROY:
            user32.PostQuitMessage(0)
            return 0
        return user32.DefWindowProcW(hwnd, msg, wparam, lparam)

    wnd_proc_ref = WNDPROC(_wnd_proc)
    wc = WNDCLASSEXW()
    wc.cbSize = ctypes.sizeof(WNDCLASSEXW)
    wc.lpfnWndProc = wnd_proc_ref
    wc.hInstance = hinstance
    wc.lpszClassName = "WiFiPulseTrayWnd"

    if not user32.RegisterClassExW(ctypes.byref(wc)):
        raise RuntimeError(f"RegisterClassExW failed: {ctypes.get_last_error()}")

    hwnd = user32.CreateWindowExW(0, "WiFiPulseTrayWnd", "WiFi Pulse", 0, 0, 0, 0, 0, None, None, hinstance, None)
    if not hwnd:
        raise RuntimeError(f"CreateWindowExW failed: {ctypes.get_last_error()}")
    hwnd_holder.append(hwnd)

    _update_tray(NIM_ADD)
    monitor.add_pause_listener(lambda _p: user32.PostMessageW(hwnd, WM_SYNC_ICON, 0, 0))

    msg_struct = wintypes.MSG()
    while user32.GetMessageW(ctypes.byref(msg_struct), None, 0, 0) > 0:
        user32.TranslateMessage(ctypes.byref(msg_struct))
        user32.DispatchMessageW(ctypes.byref(msg_struct))

    uvi_server.should_exit = True
    server_thread.join(timeout=5.0)
    if icon_active:
        user32.DestroyIcon(icon_active)
    if icon_paused:
        user32.DestroyIcon(icon_paused)
    if _mutex:
        kernel32.CloseHandle(_mutex)


if __name__ == "__main__":
    main()
