"""Native cross-platform desktop launcher for WiFi Pulse (Windows WebView2 & macOS WKWebView)."""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import threading
import time
import urllib.request
from typing import Any

from config import IS_FROZEN, settings
from setup_helper import is_admin, restore_pc_dns_if_modified


def _wait_for_server(port: int, timeout: float = 15.0) -> bool:
    url = f"http://127.0.0.1:{port}/api/state"
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.0) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            time.sleep(0.25)
    return False


def _ensure_elevated(args: argparse.Namespace) -> None:
    """Elevate on packaged launch so firewall/DNS setup and port 53 work with zero terminal steps."""
    if args.demo or args.no_elevate or is_admin():
        return

    if sys.platform == "win32" and args.elevate:
        import ctypes

        exe = sys.executable
        params = " ".join(f'"{a}"' for a in sys.argv[1:]) if IS_FROZEN else f'"{os.path.abspath(__file__)}" ' + " ".join(f'"{a}"' for a in sys.argv[1:])
        rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params + " --no-elevate", None, 1)
        if rc > 32:
            sys.exit(0)

    if sys.platform == "darwin" and args.elevate:
        # Relaunch the packaged macOS binary via Apple's native Touch ID / password dialog
        exe = sys.executable.replace('"', '\\"')
        pass_args = " ".join(f'"{a}"' for a in sys.argv[1:] if a != "--no-elevate")
        cmd = f'"{exe}" {pass_args} --no-elevate >/dev/null 2>&1 &'
        osa = f'do shell script "{cmd.replace(chr(34), chr(92) + chr(34))}" with administrator privileges'
        res = subprocess.run(["osascript", "-e", osa], capture_output=True, text=True, timeout=45)
        if res.returncode == 0:
            sys.exit(0)


def main() -> None:
    parser = argparse.ArgumentParser(description="WiFi Pulse Desktop App")
    parser.add_argument("--demo", action="store_true", help="Run in Demo Mode with simulated devices")
    parser.add_argument("--port", type=int, default=settings.port, help="Local UI port")
    parser.add_argument("--no-elevate", action="store_true", help="Skip elevation prompt on startup")
    parser.add_argument("--elevate", action="store_true", help="Request admin elevation when running from source")
    args, _unknown = parser.parse_known_args()

    _ensure_elevated(args)

    if args.demo and "--demo" not in sys.argv:
        sys.argv.append("--demo")

    import uvicorn
    import webview
    import server as srv

    config = uvicorn.Config(
        srv.app,
        host="127.0.0.1",
        port=args.port,
        log_level="warning",
        access_log=False,
    )
    uv_server = uvicorn.Server(config)

    def _open_router_window(url: str) -> bool:
        try:
            webview.create_window(
                "Router Admin Login",
                url,
                width=1100,
                height=760,
                min_size=(800, 560),
            )
            return True
        except Exception:
            return False

    srv.set_router_window_opener(_open_router_window)

    t = threading.Thread(target=uv_server.run, name="wifipulse-uvicorn", daemon=True)
    t.start()
    _wait_for_server(args.port, timeout=15.0)

    try:
        webview.create_window(
            "WiFi Pulse",
            f"http://127.0.0.1:{args.port}",
            width=1320,
            height=860,
            min_size=(960, 640),
            background_color="#0b1120",
        )
        webview.start()
    finally:
        uv_server.should_exit = True
        restore_pc_dns_if_modified()
        t.join(timeout=3.0)


if __name__ == "__main__":
    main()
