"""First-run setup diagnostics and zero-CLI setup actions for Windows and macOS."""

from __future__ import annotations

import base64
import ctypes
import ipaddress
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from config import ASSET_DIR, DATA_DIR, settings
from local_telemetry import detect_default_gateway, get_local_nic_bytes, get_local_wifi_phy
from routers.registry import VALID_ROUTER_MODES

if sys.platform == "win32":
    import ctypes.wintypes as wintypes

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_ADAPTER_NAME_RE = re.compile(r"^[A-Za-z0-9 _().-]+$")
_IPV4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_HOST_RE = re.compile(r"^[A-Za-z0-9.-]+$")

_modified_dns_adapter: str | None = None


def _platform_name() -> str:
    if sys.platform == "win32":
        return "windows"
    if sys.platform == "darwin":
        return "macos"
    return "linux"


def is_admin() -> bool:
    """Return True if the current process has Administrator (Windows) or root (macOS/POSIX) rights."""
    if sys.platform == "win32":
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    geteuid = getattr(os, "geteuid", None)
    if callable(geteuid):
        try:
            return int(geteuid()) == 0
        except Exception:
            return False
    return False


def _run_quiet(cmd: list[str], timeout: float = 4.0) -> tuple[int, str, str]:
    try:
        res = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            creationflags=_CREATE_NO_WINDOW,
        )
        return res.returncode, res.stdout or "", res.stderr or ""
    except Exception as exc:
        return 1, "", str(exc)


def _detect_macos_network_service(iface: str) -> str:
    rc, out, _err = _run_quiet(["networksetup", "-listallhardwareports"], timeout=3.0)
    if rc == 0 and out:
        cur_port = ""
        for line in out.splitlines():
            m_p = re.match(r"^\s*Hardware Port:\s*(.+)$", line)
            if m_p:
                cur_port = m_p.group(1).strip()
            m_d = re.match(r"^\s*Device:\s*(\S+)\s*$", line)
            if m_d and m_d.group(1).strip() == iface and cur_port:
                if _ADAPTER_NAME_RE.match(cur_port):
                    return cur_port
    return "Wi-Fi"


def _detect_active_interface() -> dict[str, str]:
    router_host, local_ip = detect_default_gateway()
    phy = get_local_wifi_phy()
    local_mac = str(phy.get("mac") or "")
    nic = get_local_nic_bytes(local_mac or None)
    if not local_mac and nic.get("mac"):
        local_mac = str(nic["mac"])

    if sys.platform == "darwin":
        iface = str(nic.get("alias") or "en0").strip() or "en0"
        service = _detect_macos_network_service(iface)
        return {
            "router_host": router_host,
            "local_ip": local_ip,
            "local_mac": local_mac,
            "adapter_name": service,
        }

    adapter_name = ""
    if sys.platform == "win32":
        rc, out, _err = _run_quiet(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue "
                "| Sort-Object RouteMetric, InterfaceMetric | Select-Object -First 1 -ExpandProperty InterfaceAlias)",
            ],
            timeout=4.0,
        )
        if rc == 0 and out.strip():
            cand = out.strip().splitlines()[0].strip()
            if _ADAPTER_NAME_RE.match(cand):
                adapter_name = cand

    if not adapter_name:
        raw_alias = str(nic.get("alias") or "Wi-Fi").strip()
        if _ADAPTER_NAME_RE.match(raw_alias) and "lightweight filter" not in raw_alias.lower():
            adapter_name = raw_alias
        else:
            adapter_name = "Wi-Fi"

    return {
        "router_host": router_host,
        "local_ip": local_ip,
        "local_mac": local_mac,
        "adapter_name": adapter_name,
    }


def parse_netsh_dns_output(text: str) -> tuple[bool, list[str]]:
    """Parse `netsh interface ipv4 show dnsservers` output into (is_dhcp, dns_servers)."""
    lower = text.lower()
    is_dhcp = "configured through dhcp" in lower
    if "statically configured" in lower:
        is_dhcp = False

    servers: list[str] = []
    in_dns_block = False
    for line in text.splitlines():
        low_line = line.lower()
        if "dns servers" in low_line:
            in_dns_block = True
        elif in_dns_block and line.strip() and not line[0].isspace():
            in_dns_block = False
        elif in_dns_block and "register with which suffix" in low_line:
            in_dns_block = False

        if in_dns_block:
            for match in _IPV4_RE.findall(line):
                try:
                    ipaddress.IPv4Address(match)
                except ValueError:
                    continue
                if match not in servers:
                    servers.append(match)
    return is_dhcp, servers


def parse_macos_dns_output(text: str) -> tuple[bool, list[str]]:
    """Parse `networksetup -getdnsservers` output into (is_dhcp, dns_servers)."""
    lower = text.lower()
    if "there aren't any dns servers set" in lower or "error" in lower:
        return True, []
    servers: list[str] = []
    for match in _IPV4_RE.findall(text):
        try:
            ipaddress.IPv4Address(match)
        except ValueError:
            continue
        if match not in servers:
            servers.append(match)
    return False, servers


def get_adapter_dns_info(adapter_name: str) -> tuple[bool, list[str]]:
    safe_name = adapter_name if _ADAPTER_NAME_RE.match(adapter_name) else "Wi-Fi"
    if sys.platform == "darwin":
        rc, out, _err = _run_quiet(["networksetup", "-getdnsservers", safe_name], timeout=3.0)
        is_dhcp, servers = parse_macos_dns_output(out)
        if is_dhcp and not servers:
            rc2, sc_out, _ = _run_quiet(["scutil", "--dns"], timeout=3.0)
            if rc2 == 0:
                for m in re.findall(r"nameserver\[\d+\]\s*:\s*(\d+\.\d+\.\d+\.\d+)", sc_out):
                    if m not in servers:
                        servers.append(m)
        return is_dhcp, servers

    if sys.platform != "win32":
        return True, []

    rc, out, _err = _run_quiet(["netsh", "interface", "ipv4", "show", "dnsservers", f"name={safe_name}"], timeout=3.0)
    if rc != 0 and not out:
        return True, []
    return parse_netsh_dns_output(out)


def check_windows_firewall_dns() -> dict[str, bool]:
    """Check whether inbound UDP/TCP port 53 rules for WiFi Pulse exist and are enabled."""
    if sys.platform != "win32":
        ok = is_admin()
        return {"udp_ok": ok, "tcp_ok": ok, "ready": ok}

    def _rule_ok(name: str) -> bool:
        rc, out, _err = _run_quiet(["netsh", "advfirewall", "firewall", "show", "rule", f"name={name}"], timeout=3.0)
        if rc != 0:
            return False
        low = out.lower()
        return ("enabled:" in low and "yes" in low) and ("action:" in low and "allow" in low)

    udp_ok = _rule_ok("WiFiPulse-LAN-DNS-UDP")
    tcp_ok = _rule_ok("WiFiPulse-LAN-DNS-TCP")
    return {"udp_ok": udp_ok, "tcp_ok": tcp_ok, "ready": udp_ok and tcp_ok}


def check_network_profile(adapter_name: str) -> str:
    """Return Windows network profile category ('Private', 'Public', 'Domain', or 'Unknown')."""
    if sys.platform != "win32":
        return "Private"
    safe_name = adapter_name if _ADAPTER_NAME_RE.match(adapter_name) else "Wi-Fi"
    ps_cmd = (
        f"(Get-NetConnectionProfile -InterfaceAlias '{safe_name}' -ErrorAction SilentlyContinue "
        "| Select-Object -First 1 -ExpandProperty NetworkCategory)"
    )
    rc, out, _err = _run_quiet(["powershell", "-NoProfile", "-Command", ps_cmd], timeout=4.0)
    if rc == 0:
        cat = out.strip().splitlines()[0].strip() if out.strip() else ""
        if cat in ("Private", "Public", "Domain"):
            return cat
    return "Unknown"


def _has_env_router_pass(env_path: Path | None = None) -> bool:
    path = env_path or (DATA_DIR / ".env")
    if not path.exists():
        return False
    try:
        for raw_line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            if key.strip() == "ROUTER_PASS":
                return bool(val.strip().strip('"').strip("'"))
    except OSError:
        return False
    return False


def get_setup_status(monitor: Any, is_demo: bool = False) -> dict[str, Any]:
    """Build current first-run setup diagnostics without exposing secrets."""
    state = monitor.get_state() if monitor else {}
    dns_status = state.get("dns_status") or {}
    router_info = state.get("router_info") or {}
    router_dhcp_dns = dns_status.get("router_dhcp_dns") or {}

    if is_demo:
        return {
            "demo": True,
            "platform": _platform_name(),
            "is_admin": False,
            "overall_ready": False,
            "router_mode": "auto",
            "router_host": "192.168.1.1",
            "router_vendor": "Simulated Router",
            "supports_dhcp_control": False,
            "local_ip": "192.168.1.50",
            "local_mac": "AA:BB:CC:11:22:33",
            "adapter_name": "Wi-Fi",
            "network_profile": "Private",
            "firewall_ready": False,
            "firewall_udp": False,
            "firewall_tcp": False,
            "pc_dns_is_dhcp": True,
            "pc_dns_servers": ["8.8.8.8"],
            "pc_dns_state": "stale_dhcp",
            "dns_logger_running": True,
            "dns_client_count": 2,
            "router_dhcp_dns": {"primary": "", "secondary": "", "pointing_to_this_pc": False, "mode": "default"},
            "router_dns_ok": False,
            "has_env_router_pass": False,
        }

    iface = _detect_active_interface()
    local_ip = str(dns_status.get("bind_ip") or iface["local_ip"])
    router_host = str(router_info.get("host") or iface["router_host"] or settings.router_host)
    adapter_name = iface["adapter_name"]
    admin_active = is_admin()
    dns_logger_running = bool(dns_status.get("running"))

    if sys.platform == "win32":
        fw = check_windows_firewall_dns()
    else:
        fw_ok = admin_active or dns_logger_running
        fw = {"udp_ok": fw_ok, "tcp_ok": fw_ok, "ready": fw_ok}

    profile = check_network_profile(adapter_name)
    is_dhcp, dns_servers = get_adapter_dns_info(adapter_name)

    if local_ip in dns_servers or "127.0.0.1" in dns_servers:
        pc_dns_state = "ok"
    elif is_dhcp:
        pc_dns_state = "stale_dhcp"
    else:
        pc_dns_state = "static_external"

    dns_client_count = int(dns_status.get("lan_client_count") or 0)
    router_dns_ok = bool(router_dhcp_dns.get("pointing_to_this_pc")) or dns_client_count >= 1
    supports_dhcp_control = bool((router_info.get("capabilities") or {}).get("dhcp_dns_control"))

    overall_ready = (
        fw["ready"]
        and profile != "Public"
        and pc_dns_state == "ok"
        and dns_logger_running
        and router_dns_ok
    )

    return {
        "demo": False,
        "platform": _platform_name(),
        "is_admin": admin_active,
        "overall_ready": overall_ready,
        "router_mode": settings.router_mode,
        "router_host": router_host,
        "router_vendor": str(router_info.get("vendor") or "Generic LAN"),
        "supports_dhcp_control": supports_dhcp_control,
        "local_ip": local_ip,
        "local_mac": iface["local_mac"],
        "adapter_name": adapter_name,
        "network_profile": profile,
        "firewall_ready": fw["ready"],
        "firewall_udp": fw["udp_ok"],
        "firewall_tcp": fw["tcp_ok"],
        "pc_dns_is_dhcp": is_dhcp,
        "pc_dns_servers": dns_servers,
        "pc_dns_state": pc_dns_state,
        "dns_logger_running": dns_logger_running,
        "dns_client_count": dns_client_count,
        "router_dhcp_dns": router_dhcp_dns,
        "router_dns_ok": router_dns_ok,
        "has_env_router_pass": _has_env_router_pass(),
    }


if sys.platform == "win32":
    class _SHELLEXECUTEINFOW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD),
            ("fMask", wintypes.ULONG),
            ("hwnd", wintypes.HWND),
            ("lpVerb", wintypes.LPCWSTR),
            ("lpFile", wintypes.LPCWSTR),
            ("lpParameters", wintypes.LPCWSTR),
            ("lpDirectory", wintypes.LPCWSTR),
            ("nShow", ctypes.c_int),
            ("hInstApp", wintypes.HINSTANCE),
            ("lpIDList", ctypes.c_void_p),
            ("lpClass", wintypes.LPCWSTR),
            ("hkeyClass", wintypes.HKEY),
            ("dwHotKey", wintypes.DWORD),
            ("hIcon", wintypes.HANDLE),
            ("hProcess", wintypes.HANDLE),
        ]

    _SEE_MASK_NOCLOSEPROCESS = 0x00000040


def _encode_ps_command(ps_script: str) -> str:
    return base64.b64encode(ps_script.encode("utf-16-le")).decode("ascii")


def _run_elevated_powershell(ps_script: str, timeout: float = 35.0) -> tuple[bool, str]:
    if sys.platform != "win32":
        return False, "Windows elevation is only supported on Windows."

    encoded = _encode_ps_command(ps_script)
    params = f"-NoProfile -ExecutionPolicy Bypass -EncodedCommand {encoded}"
    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    sei = _SHELLEXECUTEINFOW()
    sei.cbSize = ctypes.sizeof(_SHELLEXECUTEINFOW)
    sei.fMask = _SEE_MASK_NOCLOSEPROCESS
    sei.hwnd = None
    sei.lpVerb = "runas"
    sei.lpFile = "powershell.exe"
    sei.lpParameters = params
    sei.lpDirectory = str(DATA_DIR)
    sei.nShow = 0

    ok = shell32.ShellExecuteExW(ctypes.byref(sei))
    if not ok:
        err = ctypes.get_last_error()
        if err == 1223:
            return False, "UAC prompt was canceled."
        return (
            False,
            f"Windows blocked UAC from this background session (code {err}). Launch the desktop app directly or run the command under Advanced.",
        )

    if sei.hProcess:
        try:
            kernel32.WaitForSingleObject(sei.hProcess, int(timeout * 1000))
        finally:
            kernel32.CloseHandle(sei.hProcess)
    return True, ""


def _run_macos_admin_shell(shell_cmd: str, timeout: float = 40.0) -> tuple[bool, str]:
    escaped = shell_cmd.replace("\\", "\\\\").replace('"', '\\"')
    osa_cmd = f'do shell script "{escaped}" with administrator privileges'
    rc, _out, err = _run_quiet(["osascript", "-e", osa_cmd], timeout=timeout)
    if rc != 0:
        msg = err.strip()
        if "canceled" in msg.lower() or "-128" in msg:
            return False, "macOS administrator prompt was canceled."
        return False, msg or "macOS administrator authorization failed."
    return True, ""


def run_firewall_setup() -> dict[str, Any]:
    """Configure Windows Firewall port 53 rules (or verify macOS port 53 capability)."""
    if sys.platform == "darwin":
        if is_admin():
            return {"ok": True, "firewall_ready": True, "message": "macOS administrator mode active for local DNS (port 53)."}
        return {
            "ok": False,
            "firewall_ready": False,
            "error": "Re-open WiFi Pulse and approve the macOS password/Touch ID prompt to enable all-device port 53 DNS logging.",
        }

    if sys.platform != "win32":
        return {"ok": False, "firewall_ready": False, "error": "Unsupported OS for firewall setup."}

    if is_admin():
        for name in ("WiFiPulse-LAN-DNS", "WiFiPulse-LAN-DNS-UDP", "WiFiPulse-LAN-DNS-TCP"):
            _run_quiet(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}"], timeout=3.0)
        for proto, rname in (("UDP", "WiFiPulse-LAN-DNS-UDP"), ("TCP", "WiFiPulse-LAN-DNS-TCP")):
            _run_quiet(
                [
                    "netsh",
                    "advfirewall",
                    "firewall",
                    "add",
                    "rule",
                    f"name={rname}",
                    "dir=in",
                    "action=allow",
                    f"protocol={proto}",
                    "localport=53",
                    "remoteip=localsubnet",
                    "profile=private,domain",
                ],
                timeout=4.0,
            )
        fw = check_windows_firewall_dns()
        if fw["ready"]:
            return {"ok": True, "firewall_ready": True, "message": "Windows Firewall LAN DNS rules are active."}

    script_path = ASSET_DIR / "setup-lan-dns.ps1"
    if not script_path.exists():
        return {"ok": False, "firewall_ready": False, "error": "setup-lan-dns.ps1 not found."}

    fallback_cmd = f'powershell -ExecutionPolicy Bypass -File "{script_path}"'
    escaped_path = str(script_path).replace("'", "''")
    elev_ok, elev_err = _run_elevated_powershell(f"& '{escaped_path}'", timeout=40.0)
    fw = check_windows_firewall_dns()
    if fw["ready"]:
        return {"ok": True, "firewall_ready": True, "message": "Windows Firewall LAN DNS rules are active."}
    if not elev_ok:
        return {"ok": False, "firewall_ready": False, "error": elev_err, "fallback_cmd": fallback_cmd}
    return {
        "ok": False,
        "firewall_ready": False,
        "error": "Firewall rule check still failed after running setup script.",
        "fallback_cmd": fallback_cmd,
    }


def fix_pc_dns() -> dict[str, Any]:
    """Configure or refresh this PC/Mac's DNS so local website activity logs cleanly."""
    global _modified_dns_adapter
    iface = _detect_active_interface()
    adapter = iface["adapter_name"]
    local_ip = iface["local_ip"]
    router_host = iface["router_host"]

    if sys.platform == "darwin":
        safe_svc = adapter.replace('"', "")
        cmd_str = (
            f'networksetup -setdnsservers "{safe_svc}" {local_ip} {router_host} && '
            f'dscacheutil -flushcache && killall -HUP mDNSResponder'
        )
        if is_admin():
            _run_quiet(["networksetup", "-setdnsservers", safe_svc, local_ip, router_host], timeout=5.0)
            _run_quiet(["dscacheutil", "-flushcache"], timeout=3.0)
            _run_quiet(["killall", "-HUP", "mDNSResponder"], timeout=3.0)
        else:
            ok, err = _run_macos_admin_shell(cmd_str, timeout=35.0)
            if not ok:
                return {
                    "ok": False,
                    "method": "macos-admin",
                    "pc_dns_servers": [],
                    "pc_dns_state": "stale_dhcp",
                    "error": err,
                    "fallback_cmd": f"sudo {cmd_str}",
                }
        _modified_dns_adapter = safe_svc
        time.sleep(0.5)
        is_dhcp, dns_servers = get_adapter_dns_info(safe_svc)
        if local_ip in dns_servers:
            return {
                "ok": True,
                "method": "macos-dns",
                "pc_dns_servers": dns_servers,
                "pc_dns_state": "ok",
                "message": f"Configured {safe_svc} DNS to {', '.join(dns_servers)}.",
            }
        return {
            "ok": False,
            "method": "macos-dns",
            "pc_dns_servers": dns_servers,
            "pc_dns_state": "stale_dhcp" if is_dhcp else "static_external",
            "error": "macOS DNS did not update as expected.",
            "fallback_cmd": f"sudo {cmd_str}",
        }

    is_dhcp, dns_servers = get_adapter_dns_info(adapter)
    if is_dhcp:
        _run_quiet(["ipconfig", "/renew", adapter], timeout=8.0)
        _run_quiet(["ipconfig", "/flushdns"], timeout=4.0)
        time.sleep(0.3)
        is_dhcp, dns_servers = get_adapter_dns_info(adapter)
        if local_ip in dns_servers or "127.0.0.1" in dns_servers:
            return {
                "ok": True,
                "method": "dhcp-renew",
                "pc_dns_servers": dns_servers,
                "pc_dns_state": "ok",
                "message": f"Renewed DHCP on {adapter}. DNS is now {', '.join(dns_servers)}.",
            }

    safe_ps = adapter.replace("'", "''")
    ps_script = (
        f"$guid = (Get-NetAdapter -Name '{safe_ps}' -ErrorAction SilentlyContinue).InterfaceGuid; "
        f"if ($guid) {{ "
        f"$reg = 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\' + $guid; "
        f"Set-ItemProperty -Path $reg -Name ProfileNameServer -Value '' -ErrorAction SilentlyContinue; "
        f"Get-ChildItem $reg -ErrorAction SilentlyContinue | ForEach-Object {{ Set-ItemProperty -Path $_.PSPath -Name ProfileNameServer -Value '' -ErrorAction SilentlyContinue }} "
        f"}}; "
        f"Set-DnsClientServerAddress -InterfaceAlias '{safe_ps}' -ResetServerAddresses; "
        f"ipconfig /renew '{safe_ps}'; "
        f"ipconfig /flushdns"
    )
    if is_admin():
        _run_quiet(["powershell", "-NoProfile", "-Command", ps_script], timeout=12.0)
        time.sleep(0.6)
        is_dhcp, dns_servers = get_adapter_dns_info(adapter)
        if local_ip in dns_servers or "127.0.0.1" in dns_servers:
            return {
                "ok": True,
                "method": "admin-reset",
                "pc_dns_servers": dns_servers,
                "pc_dns_state": "ok",
                "message": f"Updated {adapter} DNS via DHCP: {', '.join(dns_servers)}.",
            }
        # Router did not hand out local_ip over DHCP yet (e.g. generic router): set local DNS directly
        direct_ps = (
            f"Set-DnsClientServerAddress -InterfaceAlias '{safe_ps}' "
            f"-ServerAddresses @('{local_ip}', '{router_host}'); "
            f"ipconfig /flushdns"
        )
        _run_quiet(["powershell", "-NoProfile", "-Command", direct_ps], timeout=10.0)
        time.sleep(0.5)
        is_dhcp, dns_servers = get_adapter_dns_info(adapter)
        if local_ip in dns_servers or "127.0.0.1" in dns_servers:
            _modified_dns_adapter = adapter
            return {
                "ok": True,
                "method": "admin-direct-dns",
                "pc_dns_servers": dns_servers,
                "pc_dns_state": "ok",
                "message": f"Configured {adapter} DNS to {', '.join(dns_servers)} (will restore DHCP on exit).",
            }

    elev_ok, elev_err = _run_elevated_powershell(ps_script, timeout=35.0)
    time.sleep(1.0)
    is_dhcp, dns_servers = get_adapter_dns_info(adapter)
    if local_ip in dns_servers or "127.0.0.1" in dns_servers:
        return {
            "ok": True,
            "method": "elevated-reset",
            "pc_dns_servers": dns_servers,
            "pc_dns_state": "ok",
            "message": f"Switched {adapter} to Automatic DNS. Current DNS: {', '.join(dns_servers)}.",
        }
    if not elev_ok:
        return {
            "ok": False,
            "method": "elevated-reset",
            "pc_dns_servers": dns_servers,
            "pc_dns_state": "stale_dhcp" if is_dhcp else "static_external",
            "error": elev_err,
            "fallback_cmd": ps_script,
        }
    return {
        "ok": False,
        "method": "elevated-reset",
        "pc_dns_servers": dns_servers,
        "pc_dns_state": "stale_dhcp" if is_dhcp else "static_external",
        "message": (
            f"Reset {adapter} to Automatic (DHCP), but your router is still handing out "
            f"{', '.join(dns_servers) or 'external DNS'}. Set Router DHCP DNS to {local_ip} first, then Re-check."
        ),
        "fallback_cmd": ps_script,
    }


def restore_pc_dns_if_modified() -> None:
    """Restore automatic DHCP DNS on exit if WiFi Pulse directly set local DNS."""
    global _modified_dns_adapter
    adapter = _modified_dns_adapter
    if not adapter:
        return
    _modified_dns_adapter = None
    try:
        if sys.platform == "win32" and is_admin():
            safe_ps = adapter.replace("'", "''")
            _run_quiet(
                [
                    "powershell",
                    "-NoProfile",
                    "-Command",
                    f"Set-DnsClientServerAddress -InterfaceAlias '{safe_ps}' -ResetServerAddresses; ipconfig /flushdns",
                ],
                timeout=6.0,
            )
        elif sys.platform == "darwin" and is_admin():
            _run_quiet(["networksetup", "-setdnsservers", adapter, "Empty"], timeout=5.0)
            _run_quiet(["dscacheutil", "-flushcache"], timeout=3.0)
            _run_quiet(["killall", "-HUP", "mDNSResponder"], timeout=3.0)
    except Exception:
        pass


def auto_setup_all(monitor: Any) -> dict[str, Any]:
    """Run all automatic local setup steps (firewall, router DNS if supported, PC/Mac DNS)."""
    actions: list[str] = []
    errors: list[str] = []
    fallback_cmd = ""

    st = get_setup_status(monitor, False)

    if not st.get("firewall_ready"):
        fw_res = run_firewall_setup()
        if fw_res.get("ok"):
            actions.append("Configured LAN DNS permissions")
        else:
            errors.append(fw_res.get("error") or "Could not configure firewall.")
            fallback_cmd = fallback_cmd or str(fw_res.get("fallback_cmd") or "")

    if st.get("supports_dhcp_control") and not (st.get("router_dhcp_dns") or {}).get("pointing_to_this_pc"):
        try:
            r_res = monitor.set_router_lan_dns("fallback")
            if r_res.get("ok"):
                actions.append("Set router DHCP DNS to Safe Fallback")
        except Exception as exc:
            errors.append(f"Router DNS update failed: {exc}")

    if st.get("pc_dns_state") != "ok":
        dns_res = fix_pc_dns()
        if dns_res.get("ok"):
            actions.append("Configured this device's DNS")
        else:
            errors.append(dns_res.get("error") or dns_res.get("message") or "Could not update this device's DNS.")
            fallback_cmd = fallback_cmd or str(dns_res.get("fallback_cmd") or "")

    updated = get_setup_status(monitor, False)
    if errors:
        msg = " | ".join(errors)
    elif actions:
        msg = "Completed: " + ", ".join(actions) + "."
    else:
        msg = "All automatic checks are already complete."

    return {
        "ok": len(errors) == 0,
        "actions": actions,
        "message": msg,
        "fallback_cmd": fallback_cmd,
        "status": updated,
    }


def update_env_file(env_path: Path, updates: dict[str, str]) -> None:
    """Safely update keys in a .env file while preserving comments and unrelated keys."""
    clean_updates: dict[str, str] = {}
    for k, v in updates.items():
        clean_k = re.sub(r"[^A-Za-z0-9_]", "", str(k))
        if not clean_k:
            continue
        clean_v = str(v).replace("\r", "").replace("\n", "").strip()
        clean_updates[clean_k] = clean_v

    existing_lines = env_path.read_text(encoding="utf-8", errors="ignore").splitlines() if env_path.exists() else []
    out_lines: list[str] = []
    seen: set[str] = set()
    for line in existing_lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            out_lines.append(line)
            continue
        key = stripped.split("=", 1)[0].strip()
        if key in clean_updates:
            out_lines.append(f"{key}={clean_updates[key]}")
            seen.add(key)
        else:
            out_lines.append(line)

    for key, val in clean_updates.items():
        if key not in seen:
            out_lines.append(f"{key}={val}")

    env_path.write_text("\n".join(out_lines).rstrip("\n") + "\n", encoding="utf-8")


def save_router_config(
    router_mode: str = "auto",
    router_host: str = "auto",
    router_user: str = "admin",
    router_pass: str = "",
) -> dict[str, Any]:
    """Validate and save router adapter settings to .env (never echoes router_pass)."""
    mode = router_mode.strip().lower()
    if mode not in VALID_ROUTER_MODES:
        raise ValueError(f"Unsupported router_mode: {mode}")

    host = router_host.strip() or "auto"
    if host.lower() == "auto":
        host = "auto"
    else:
        try:
            ipaddress.IPv4Address(host)
        except ValueError:
            if not _HOST_RE.match(host):
                raise ValueError("Invalid router host or IP address")

    user = router_user.replace("\r", "").replace("\n", "").strip() or "admin"
    updates: dict[str, str] = {
        "ROUTER_MODE": mode,
        "ROUTER_HOST": host,
        "ROUTER_USER": user,
    }
    clean_pass = router_pass.replace("\r", "").replace("\n", "")
    if mode == "generic":
        updates["ROUTER_PASS"] = ""
    elif clean_pass:
        updates["ROUTER_PASS"] = clean_pass

    env_path = DATA_DIR / ".env"
    update_env_file(env_path, updates)
    return {
        "ok": True,
        "restart_required": True,
        "router_mode": mode,
        "router_host": host,
        "has_env_router_pass": _has_env_router_pass(env_path),
    }


def ensure_lan_web_firewall(port: int = 8765, enabled: bool = True) -> dict[str, Any]:
    """Allow or remove inbound LocalSubnet TCP access on the dashboard web port."""
    if sys.platform != "win32":
        return {"ok": True, "platform": sys.platform}
    if not is_admin():
        return {"ok": False, "needs_admin": True}
    rule_name = f"WiFi Pulse LAN Dashboard (TCP {int(port)})"
    if enabled:
        _run_quiet(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"], timeout=6.0)
        rc, _out, err = _run_quiet(
            [
                "netsh",
                "advfirewall",
                "firewall",
                "add",
                "rule",
                f"name={rule_name}",
                "dir=in",
                "action=allow",
                "protocol=TCP",
                f"localport={int(port)}",
                "remoteip=LocalSubnet",
                "profile=any",
            ],
            timeout=6.0,
        )
        return {"ok": rc == 0, "error": err.strip() if rc != 0 else None}
    rc, _out, err = _run_quiet(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"], timeout=6.0)
    return {"ok": True}
