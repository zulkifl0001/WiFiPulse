"""Local Windows telemetry: Win32 ctypes ICMP ping, 64-bit NIC counters, Wi-Fi PHY, and OUI lookup."""

from __future__ import annotations

import ctypes
import re
import socket
import struct
import subprocess
import sys
from typing import Any

if sys.platform == "win32":
    import ctypes.wintypes as wintypes

    # ---------------------------------------------------------------------------
    # Win32 iphlpapi.dll Ping (IcmpCreateFile / IcmpSendEcho / IcmpCloseHandle)
    # ---------------------------------------------------------------------------
    _iphlpapi = ctypes.WinDLL("iphlpapi")

    _iphlpapi.IcmpCreateFile.restype = wintypes.HANDLE
    _iphlpapi.IcmpCreateFile.argtypes = []

    _iphlpapi.IcmpCloseHandle.restype = wintypes.BOOL
    _iphlpapi.IcmpCloseHandle.argtypes = [wintypes.HANDLE]

    class _IP_OPTION_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("Ttl", ctypes.c_ubyte),
            ("Tos", ctypes.c_ubyte),
            ("Flags", ctypes.c_ubyte),
            ("OptionsSize", ctypes.c_ubyte),
            ("OptionsData", ctypes.c_void_p),
        ]

    class _ICMP_ECHO_REPLY(ctypes.Structure):
        _fields_ = [
            ("Address", ctypes.c_uint32),
            ("Status", ctypes.c_uint32),
            ("RoundTripTime", ctypes.c_uint32),
            ("DataSize", ctypes.c_uint16),
            ("Reserved", ctypes.c_uint16),
            ("Data", ctypes.c_void_p),
            ("Options", _IP_OPTION_INFORMATION),
        ]

    _iphlpapi.IcmpSendEcho.restype = wintypes.DWORD
    _iphlpapi.IcmpSendEcho.argtypes = [
        wintypes.HANDLE,
        ctypes.c_uint32,
        ctypes.c_void_p,
        wintypes.WORD,
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
    ]


def _parse_unix_ping(out: str) -> float | None:
    m = re.search(r"time[=<]\s*([\d.]+)\s*ms", out, re.IGNORECASE)
    if not m:
        return None
    try:
        return float(m.group(1))
    except ValueError:
        return None


def ping_host(ip: str, timeout_ms: int = 1000) -> float | None:
    """Send a single ICMP echo request and return RTT in ms."""
    if sys.platform != "win32":
        try:
            res = subprocess.run(
                ["ping", "-c", "1", "-t", str(max(1, int((timeout_ms + 999) // 1000))), ip],
                capture_output=True,
                text=True,
                timeout=max(2, timeout_ms / 1000.0 + 1.0),
            )
            if res.returncode == 0:
                return _parse_unix_ping(res.stdout)
        except Exception:
            pass
        return None

    try:
        addr_int = struct.unpack("<I", socket.inet_aton(ip))[0]
    except OSError:
        return None

    handle = _iphlpapi.IcmpCreateFile()
    if handle == wintypes.HANDLE(-1).value or not handle:
        return None

    try:
        payload = b"wifipulse"
        reply_buf = ctypes.create_string_buffer(ctypes.sizeof(_ICMP_ECHO_REPLY) + len(payload) + 64)
        count = _iphlpapi.IcmpSendEcho(
            handle,
            addr_int,
            payload,
            len(payload),
            None,
            reply_buf,
            len(reply_buf),
            timeout_ms,
        )
        if count == 0:
            return None
        reply = _ICMP_ECHO_REPLY.from_buffer_copy(reply_buf)
        if reply.Status != 0:
            return None
        return float(reply.RoundTripTime)
    finally:
        _iphlpapi.IcmpCloseHandle(handle)


# ---------------------------------------------------------------------------
# 64-bit NIC Byte Counters via Win32 GetIfTable2 / macOS netstat -ibn
# ---------------------------------------------------------------------------
if sys.platform == "win32":
    class _MIB_IF_ROW2(ctypes.Structure):
        _fields_ = [
            ("InterfaceLuid", ctypes.c_uint64),
            ("InterfaceIndex", ctypes.c_uint32),
            ("InterfaceGuid", ctypes.c_ubyte * 16),
            ("Alias", ctypes.c_wchar * 257),
            ("Description", ctypes.c_wchar * 257),
            ("PhysicalAddressLength", ctypes.c_uint32),
            ("PhysicalAddress", ctypes.c_ubyte * 32),
            ("PermanentPhysicalAddress", ctypes.c_ubyte * 32),
            ("Mtu", ctypes.c_uint32),
            ("Type", ctypes.c_uint32),
            ("TunnelType", ctypes.c_uint32),
            ("MediaType", ctypes.c_uint32),
            ("PhysicalMediumType", ctypes.c_uint32),
            ("AccessType", ctypes.c_uint32),
            ("DirectionType", ctypes.c_uint32),
            ("InterfaceAndOperStatusFlags", ctypes.c_ubyte),
            ("OperStatus", ctypes.c_uint32),
            ("AdminStatus", ctypes.c_uint32),
            ("MediaConnectState", ctypes.c_uint32),
            ("NetworkGuid", ctypes.c_ubyte * 16),
            ("ConnectionType", ctypes.c_uint32),
            ("TransmitLinkSpeed", ctypes.c_uint64),
            ("ReceiveLinkSpeed", ctypes.c_uint64),
            ("InOctets", ctypes.c_uint64),
            ("InUcastPkts", ctypes.c_uint64),
            ("InNUcastPkts", ctypes.c_uint64),
            ("InDiscards", ctypes.c_uint64),
            ("InErrors", ctypes.c_uint64),
            ("InUnknownProtos", ctypes.c_uint64),
            ("InUcastOctets", ctypes.c_uint64),
            ("InMulticastOctets", ctypes.c_uint64),
            ("InBroadcastOctets", ctypes.c_uint64),
            ("OutOctets", ctypes.c_uint64),
            ("OutUcastPkts", ctypes.c_uint64),
            ("OutNUcastPkts", ctypes.c_uint64),
            ("OutDiscards", ctypes.c_uint64),
            ("OutErrors", ctypes.c_uint64),
            ("OutUcastOctets", ctypes.c_uint64),
            ("OutMulticastOctets", ctypes.c_uint64),
            ("OutBroadcastOctets", ctypes.c_uint64),
            ("OutQLen", ctypes.c_uint64),
        ]

    _iphlpapi.GetIfTable2.restype = ctypes.c_uint32
    _iphlpapi.GetIfTable2.argtypes = [ctypes.POINTER(ctypes.c_void_p)]
    _iphlpapi.FreeMibTable.restype = None
    _iphlpapi.FreeMibTable.argtypes = [ctypes.c_void_p]

    _iphlpapi.SendARP.restype = ctypes.c_uint32
    _iphlpapi.SendARP.argtypes = [
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.ULONG),
    ]


def _normalize_mac(mac_raw: str) -> str | None:
    parts = [p for p in re.split(r"[:-]", mac_raw.strip()) if p]
    if len(parts) != 6:
        return None
    try:
        norm = ":".join(f"{int(p, 16):02X}" for p in parts)
    except ValueError:
        return None
    if norm in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"):
        return None
    return norm


def _parse_macos_route(out: str) -> tuple[str, str]:
    gw = ""
    iface = ""
    for line in out.splitlines():
        m_gw = re.match(r"^\s*gateway:\s*(\d+\.\d+\.\d+\.\d+)\s*$", line)
        if m_gw:
            gw = m_gw.group(1)
        m_if = re.match(r"^\s*interface:\s*(\S+)\s*$", line)
        if m_if:
            iface = m_if.group(1)
    return gw, iface


def _parse_macos_arp_line(out: str) -> str | None:
    if "(incomplete)" in out.lower():
        return None
    m = re.search(r"\bat\s+([0-9a-fA-F]{1,2}(?::[0-9a-fA-F]{1,2}){5})\b", out)
    if not m:
        return None
    mac = _normalize_mac(m.group(1))
    if not mac or mac.startswith("01:00:5E:"):
        return None
    return mac


def _parse_macos_netstat_ibn(out: str, iface: str) -> dict[str, Any]:
    for line in out.splitlines():
        cols = line.split()
        if len(cols) >= 10 and cols[0] == iface and "<Link#" in cols[2]:
            mac = _normalize_mac(cols[3])
            try:
                in_octets = int(cols[6])
                out_octets = int(cols[9])
            except ValueError:
                continue
            return {
                "in_octets": in_octets,
                "out_octets": out_octets,
                "alias": iface,
                "mac": mac,
            }
    return {"in_octets": 0, "out_octets": 0, "alias": iface, "mac": None}


def _parse_macos_wifi_phy(out: str, mac: str | None = None) -> dict[str, Any]:
    in_current = False
    ssid = None
    channel = None
    band = None
    rssi_dbm = None
    tx_rate_mbps = None
    radio_type = None

    for raw in out.splitlines():
        stripped = raw.strip()
        if stripped.startswith("Current Network Information:"):
            in_current = True
            continue
        if in_current:
            if stripped.endswith(":") and ":" not in stripped[:-1] and ssid is None:
                ssid = stripped[:-1].strip()
                continue
            if stripped.startswith(("Other Local Wi-Fi Networks:", "awdl0:")):
                break
            m_ch = re.match(r"^Channel:\s*(\d+)\s*(?:\((2\.4GHz|5GHz|6GHz)[^)]*\))?", stripped, re.IGNORECASE)
            if m_ch:
                channel = int(m_ch.group(1))
                if m_ch.group(2):
                    b = m_ch.group(2).lower()
                    band = "2.4 GHz" if "2.4" in b else "5 GHz" if "5" in b else "6 GHz"
            m_sig = re.match(r"^Signal / Noise:\s*(-?\d+)\s*dBm", stripped, re.IGNORECASE)
            if m_sig:
                rssi_dbm = int(m_sig.group(1))
            m_rate = re.match(r"^Transmit Rate:\s*([\d.]+)", stripped, re.IGNORECASE)
            if m_rate:
                tx_rate_mbps = float(m_rate.group(1))
            m_phy = re.match(r"^PHY Mode:\s*(.+)$", stripped, re.IGNORECASE)
            if m_phy:
                radio_type = m_phy.group(1).strip()

    if not ssid and rssi_dbm is None and tx_rate_mbps is None:
        return {}
    if band is None and channel is not None:
        band = "2.4 GHz" if channel <= 14 else "5 GHz"
    signal_pct = max(0, min(100, (rssi_dbm + 100) * 2)) if rssi_dbm is not None else None
    return {
        "state": "connected",
        "ssid": ssid,
        "bssid": None,
        "band": band,
        "channel": channel,
        "radio_type": radio_type,
        "rx_rate_mbps": tx_rate_mbps,
        "tx_rate_mbps": tx_rate_mbps,
        "signal_pct": signal_pct,
        "rssi_dbm": rssi_dbm,
        "mac": mac,
    }


def detect_default_gateway() -> tuple[str, str]:
    """Return (gateway_ip, local_ip) for the lowest-metric IPv4 default route."""
    if sys.platform == "darwin":
        try:
            res = subprocess.run(["route", "-n", "get", "default"], capture_output=True, text=True, timeout=3)
            gw, iface = _parse_macos_route(res.stdout)
            if gw:
                local_ip = "127.0.0.1"
                if iface:
                    ip_res = subprocess.run(["ipconfig", "getifaddr", iface], capture_output=True, text=True, timeout=2)
                    if ip_res.returncode == 0 and ip_res.stdout.strip():
                        local_ip = ip_res.stdout.strip()
                return gw, local_ip
        except Exception:
            pass
        return "192.168.1.1", "127.0.0.1"

    if sys.platform != "win32":
        return "192.168.1.1", "127.0.0.1"
    try:
        res = subprocess.run(
            ["route", "print", "0.0.0.0"],
            capture_output=True,
            text=True,
            timeout=3,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        candidates: list[tuple[int, str, str]] = []
        for line in res.stdout.splitlines():
            m = re.match(
                r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+)",
                line,
            )
            if m:
                candidates.append((int(m.group(3)), m.group(1), m.group(2)))
        if candidates:
            candidates.sort(key=lambda x: x[0])
            _metric, gw, local_ip = candidates[0]
            return gw, local_ip
    except Exception:
        pass
    return "192.168.1.1", "127.0.0.1"


def send_arp_ip(ip: str) -> str | None:
    """Resolve an IPv4 address on the local LAN to a MAC address."""
    if sys.platform != "win32":
        if sys.platform == "darwin":
            try:
                subprocess.run(["ping", "-c", "1", "-t", "1", ip], capture_output=True, timeout=1.5)
                res = subprocess.run(["arp", "-n", ip], capture_output=True, text=True, timeout=2)
                return _parse_macos_arp_line(res.stdout)
            except Exception:
                return None
        return None
    try:
        dest_ip = struct.unpack("<I", socket.inet_aton(ip))[0]
    except OSError:
        return None
    mac_buf = (ctypes.c_ubyte * 8)()
    phy_len = wintypes.ULONG(6)
    err = _iphlpapi.SendARP(dest_ip, 0, ctypes.byref(mac_buf), ctypes.byref(phy_len))
    if err != 0 or phy_len.value != 6:
        return None
    mac = ":".join(f"{mac_buf[i]:02X}" for i in range(6))
    if mac == "00:00:00:00:00:00" or mac == "FF:FF:FF:FF:FF:FF":
        return None
    return mac


def get_local_nic_bytes(target_mac: str | None = None) -> dict[str, Any]:
    """Return exact 64-bit InOctets/OutOctets for the active Wi-Fi/default adapter."""
    if sys.platform == "darwin":
        try:
            r_res = subprocess.run(["route", "-n", "get", "default"], capture_output=True, text=True, timeout=2)
            _gw, iface = _parse_macos_route(r_res.stdout)
            iface = iface or "en0"
            n_res = subprocess.run(["netstat", "-ibn"], capture_output=True, text=True, timeout=3)
            return _parse_macos_netstat_ibn(n_res.stdout, iface)
        except Exception:
            return {"in_octets": 0, "out_octets": 0, "alias": "en0", "mac": None}
    if sys.platform != "win32":
        return {"in_octets": 0, "out_octets": 0, "alias": None, "mac": None}
    norm_target = target_mac.replace("-", ":").upper() if target_mac else None
    table_ptr = ctypes.c_void_p()
    err = _iphlpapi.GetIfTable2(ctypes.byref(table_ptr))
    if err != 0 or not table_ptr:
        return {"in_octets": 0, "out_octets": 0, "alias": None, "mac": None}

    try:
        num_entries = ctypes.c_uint32.from_address(table_ptr.value).value
        row_size = ctypes.sizeof(_MIB_IF_ROW2)
        # MIB_IF_TABLE2 starts with ULONG NumEntries + 4 bytes padding on x64 = offset 8
        first_row_addr = table_ptr.value + 8

        best: dict[str, Any] | None = None
        for i in range(num_entries):
            row = _MIB_IF_ROW2.from_address(first_row_addr + i * row_size)
            if row.PhysicalAddressLength == 6:
                mac = ":".join(f"{row.PhysicalAddress[j]:02X}" for j in range(6))
            else:
                mac = ""
            if norm_target and mac == norm_target:
                return {
                    "in_octets": int(row.InOctets),
                    "out_octets": int(row.OutOctets),
                    "alias": row.Alias,
                    "mac": mac,
                }
            # Fallback: IEEE 802.11 wireless interface (Type == 71) that is up (OperStatus == 1)
            if row.Type == 71 and row.OperStatus == 1 and (row.InOctets > 0 or row.OutOctets > 0):
                best = {
                    "in_octets": int(row.InOctets),
                    "out_octets": int(row.OutOctets),
                    "alias": row.Alias,
                    "mac": mac,
                }
        return best or {"in_octets": 0, "out_octets": 0, "alias": None, "mac": None}
    finally:
        _iphlpapi.FreeMibTable(table_ptr)


# ---------------------------------------------------------------------------
# Local Wi-Fi PHY Telemetry via netsh wlan show interfaces
# ---------------------------------------------------------------------------
def get_local_wifi_phy() -> dict[str, Any]:
    """Parse local Wi-Fi PHY metrics from netsh (Windows) or system_profiler (macOS)."""
    if sys.platform == "darwin":
        try:
            nic = get_local_nic_bytes()
            res = subprocess.run(["system_profiler", "SPAirPortDataType"], capture_output=True, text=True, timeout=6)
            return _parse_macos_wifi_phy(res.stdout, mac=nic.get("mac"))
        except Exception:
            return {}
    if sys.platform != "win32":
        return {}
    try:
        res = subprocess.run(
            ["netsh", "wlan", "show", "interfaces"],
            capture_output=True,
            text=True,
            timeout=3,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        out = res.stdout
    except Exception:
        return {}

    def _find(pattern: str) -> str | None:
        m = re.search(pattern, out, re.MULTILINE | re.IGNORECASE)
        return m.group(1).strip() if m else None

    def _float(pattern: str) -> float | None:
        val = _find(pattern)
        if not val:
            return None
        try:
            return float(val)
        except ValueError:
            return None

    def _int(pattern: str) -> int | None:
        val = _find(pattern)
        if not val:
            return None
        try:
            return int(val)
        except ValueError:
            return None

    mac_raw = _find(r"^\s*Physical address\s*:\s*(.+)$")
    mac_norm = mac_raw.replace("-", ":").upper() if mac_raw else None

    return {
        "state": _find(r"^\s*State\s*:\s*(.+)$"),
        "ssid": _find(r"^\s*SSID\s*:\s*(.+)$"),
        "bssid": (_find(r"^\s*AP BSSID\s*:\s*(.+)$") or "").upper() or None,
        "band": _find(r"^\s*Band\s*:\s*(.+)$"),
        "channel": _int(r"^\s*Channel\s*:\s*(\d+)"),
        "radio_type": _find(r"^\s*Radio type\s*:\s*(.+)$"),
        "rx_rate_mbps": _float(r"^\s*Receive rate \(Mbps\)\s*:\s*([\d.]+)"),
        "tx_rate_mbps": _float(r"^\s*Transmit rate \(Mbps\)\s*:\s*([\d.]+)"),
        "signal_pct": _int(r"^\s*Signal\s*:\s*(\d+)%"),
        "rssi_dbm": _int(r"^\s*Rssi\s*:\s*(-?\d+)"),
        "mac": mac_norm,
    }


# ---------------------------------------------------------------------------
# Built-in MAC OUI Vendor Lookup + Randomized Private MAC Detection
# ---------------------------------------------------------------------------
_OUI_PREFIXES: dict[str, str] = {
    # TP-Link
    "68:FF:7B": "TP-Link", "50:C7:BF": "TP-Link", "B0:BE:76": "TP-Link", "C0:25:E9": "TP-Link",
    "E8:DE:27": "TP-Link", "98:DA:C4": "TP-Link", "AC:84:C6": "TP-Link", "14:CC:20": "TP-Link",
    # Intel
    "70:08:10": "Intel", "8C:8D:28": "Intel", "A4:4C:C8": "Intel", "D4:3D:7E": "Intel",
    "DC:71:96": "Intel", "E4:A4:71": "Intel", "F8:63:3F": "Intel", "34:13:E8": "Intel",
    "48:51:B7": "Intel", "00:1B:21": "Intel", "B4:B6:76": "Intel", "7C:B2:7D": "Intel",
    # Samsung
    "6C:C7:EC": "Samsung", "BC:14:85": "Samsung", "CC:07:AB": "Samsung", "D0:22:BE": "Samsung",
    "E4:92:FB": "Samsung", "F4:42:8F": "Samsung", "00:16:32": "Samsung", "5C:49:7D": "Samsung",
    "94:35:0A": "Samsung", "A0:CC:2B": "Samsung", "38:01:95": "Samsung", "8C:77:12": "Samsung",
    # Apple
    "00:03:93": "Apple", "00:1C:B3": "Apple", "04:0C:CE": "Apple", "18:AF:61": "Apple",
    "28:CF:E9": "Apple", "3C:15:C2": "Apple", "40:6C:8F": "Apple", "54:26:96": "Apple",
    "60:F8:1D": "Apple", "70:56:81": "Apple", "84:FC:FE": "Apple", "98:01:A7": "Apple",
    "A4:83:E7": "Apple", "BC:52:B7": "Apple", "C8:2A:14": "Apple", "DC:2B:2A": "Apple",
    "F0:18:98": "Apple", "F8:FF:C2": "Apple",
    # Realtek / Lenovo / Dell / HP / Asus
    "1C:CE:51": "Realtek / PC", "00:E0:4C": "Realtek", "52:54:00": "QEMU / Virtual",
    "00:15:5D": "Microsoft Hyper-V", "00:50:56": "VMware",
    "98:FA:9B": "Lenovo", "54:EE:75": "Lenovo", "C8:5B:76": "Lenovo",
    "D4:BE:D9": "Dell", "F8:B1:56": "Dell", "00:14:22": "Dell",
    "3C:D9:2B": "HP", "D4:C9:EF": "HP", "94:57:A5": "HP",
    "04:D4:C4": "ASUS", "2C:FD:A1": "ASUS", "AC:9E:17": "ASUS",
    # Xiaomi / Huawei / Google / OnePlus / Sony / Nintendo
    "64:09:80": "Xiaomi", "28:6C:07": "Xiaomi", "7C:1D:D9": "Xiaomi", "F8:A4:5F": "Xiaomi",
    "00:E0:FC": "Huawei", "48:46:FB": "Huawei", "88:28:B3": "Huawei",
    "F4:F5:D8": "Google", "3C:5A:B4": "Google", "94:EB:2C": "Google",
    "94:65:2D": "OnePlus", "C0:EE:FB": "OnePlus",
    "00:04:1F": "Sony", "F8:D0:AC": "Sony",
    "98:B6:E9": "Nintendo", "E8:4E:CE": "Nintendo",
    "B8:27:EB": "Raspberry Pi", "DC:A6:32": "Raspberry Pi", "E4:5F:01": "Raspberry Pi",
}


def lookup_vendor(mac: str) -> tuple[str, bool]:
    """Return (vendor_name, is_private_mac) for a MAC address."""
    clean = mac.replace("-", ":").upper().strip()
    parts = clean.split(":")
    if len(parts) != 6:
        return "Unknown", False
    try:
        first_octet = int(parts[0], 16)
    except ValueError:
        return "Unknown", False

    # Locally administered bit (bit 1 of first octet) -> Randomized / Private MAC
    is_private = (first_octet & 0x02) != 0
    prefix = ":".join(parts[:3])
    if prefix in _OUI_PREFIXES:
        return _OUI_PREFIXES[prefix], is_private
    if is_private:
        return "Private MAC (Randomized)", True
    return "Unknown Vendor", False


if __name__ == "__main__":
    phy = get_local_wifi_phy()
    print("Wi-Fi PHY:", phy)
    nic = get_local_nic_bytes(phy.get("mac"))
    print("NIC 64-bit:", nic)
    gw_rtt = ping_host("192.168.1.1")
    wan_rtt = ping_host("1.1.1.1")
    print(f"Ping -> 192.168.1.1: {gw_rtt} ms | 1.1.1.1: {wan_rtt} ms")
    for test_mac in ["00:1B:21:00:00:01", "02:00:5E:00:00:02", "68:FF:7B:00:00:03", "6C:C7:EC:00:00:04", "1C:CE:51:00:00:05"]:
        print(f"  {test_mac} -> {lookup_vendor(test_mac)}")
