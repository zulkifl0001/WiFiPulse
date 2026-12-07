"""Live TCP process -> remote server/service tracker for this Windows PC."""

from __future__ import annotations

import ctypes
import re
import socket
import struct
import subprocess
import sys
import threading
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable

from config import settings
from dns_logger import classify_domain

if sys.platform == "win32":
    import ctypes.wintypes as wintypes

    # ---------------------------------------------------------------------------
    # Win32 iphlpapi.dll GetExtendedTcpTable (IPv4 TCP + Owning PID)
    # ---------------------------------------------------------------------------
    _iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    AF_INET = 2
    TCP_TABLE_OWNER_PID_ALL = 5
    ERROR_INSUFFICIENT_BUFFER = 122
    TH32CS_SNAPPROCESS = 0x00000002

    _TCP_STATES = {
        1: "CLOSED",
        2: "LISTEN",
        3: "SYN_SENT",
        4: "SYN_RCVD",
        5: "ESTABLISHED",
        6: "FIN_WAIT1",
        7: "FIN_WAIT2",
        8: "CLOSE_WAIT",
        9: "CLOSING",
        10: "LAST_ACK",
        11: "TIME_WAIT",
        12: "DELETE_TCB",
    }

    class _MIB_TCPROW_OWNER_PID(ctypes.Structure):
        _fields_ = [
            ("dwState", wintypes.DWORD),
            ("dwLocalAddr", wintypes.DWORD),
            ("dwLocalPort", wintypes.DWORD),
            ("dwRemoteAddr", wintypes.DWORD),
            ("dwRemotePort", wintypes.DWORD),
            ("dwOwningPid", wintypes.DWORD),
        ]

    class _PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.c_void_p),
            ("th32ModuleID", wintypes.DWORD),
            ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase", ctypes.c_long),
            ("dwFlags", wintypes.DWORD),
            ("szExeFile", ctypes.c_wchar * 260),
        ]

    _iphlpapi.GetExtendedTcpTable.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.DWORD),
        wintypes.BOOL,
        wintypes.ULONG,
        ctypes.c_int,
        wintypes.ULONG,
    ]
    _iphlpapi.GetExtendedTcpTable.restype = wintypes.DWORD

    _kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    _kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    _kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    _kernel32.Process32FirstW.restype = wintypes.BOOL
    _kernel32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    _kernel32.Process32NextW.restype = wintypes.BOOL
    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel32.CloseHandle.restype = wintypes.BOOL


def _get_pid_names() -> dict[int, str]:
    if sys.platform != "win32":
        return {}
    snap = _kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if not snap or snap == wintypes.HANDLE(-1).value:
        return {}
    names: dict[int, str] = {}
    try:
        pe = _PROCESSENTRY32W()
        pe.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
        if _kernel32.Process32FirstW(snap, ctypes.byref(pe)):
            while True:
                names[int(pe.th32ProcessID)] = pe.szExeFile
                if not _kernel32.Process32NextW(snap, ctypes.byref(pe)):
                    break
    finally:
        _kernel32.CloseHandle(snap)
    return names


def _parse_lsof_tcp(out: str) -> list[tuple[str, str, int, str]]:
    """Parse `lsof -iTCP -n -P` lines into (process, remote_ip, remote_port, state)."""
    rows: list[tuple[str, str, int, str]] = []
    for line in out.splitlines()[1:]:
        cols = line.split()
        if len(cols) < 9:
            continue
        proc = cols[0].replace("\\x20", " ")
        m = re.search(r"->(\d+\.\d+\.\d+\.\d+):(\d+)\s*\((\w+)\)", line)
        if not m:
            continue
        rows.append((proc, m.group(1), int(m.group(2)), m.group(3)))
    return rows


_LOCAL_GAME_PROCESSES: dict[str, str] = {
    "project8.exe": "Deadlock",
    "deadlock.exe": "Deadlock",
    "cs2.exe": "CS2",
    "dota2.exe": "Dota 2",
    "valorant-win64-shipping.exe": "Valorant",
}


def _classify_ip_prefix(ip: str) -> str:
    parts = ip.split(".")
    if len(parts) != 4:
        return "External"
    a, b = int(parts[0]), int(parts[1])
    if (a == 142 and 250 <= b <= 251) or (a == 172 and b == 217) or (a == 216 and b == 58) or (a == 74 and b == 125):
        return "Google / YouTube"
    if (a == 104 and 16 <= b <= 31) or (a == 172 and 64 <= b <= 71) or ip in ("1.1.1.1", "1.0.0.1"):
        return "Cloudflare"
    if a == 17:
        return "Apple / iCloud"
    if (a == 157 and b == 240) or (a == 31 and b == 13):
        return "Meta"
    if (a == 155 and b == 133) or (a == 162 and b == 254):
        return "Steam"
    if a in (20, 40, 52) or (a == 13 and b == 107) or (a == 204 and b == 79):
        return "Microsoft"
    if a in (3, 18, 54, 99, 34, 35):
        return "AWS / Cloud"
    if a == 23 or (a == 151 and b == 101):
        return "CDN"
    return "External"


class LocalConnectionsTracker:
    """Reads live Windows IPv4 TCP connections and resolves hosts/services asynchronously."""

    def __init__(self, dns_ip_lookup: Callable[[str], str | None] | None = None) -> None:
        self._dns_ip_lookup = dns_ip_lookup
        self._ptr_cache: OrderedDict[str, str | None] = OrderedDict()
        self._inflight: set[str] = set()
        self._lock = threading.Lock()
        self._executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix="ptr-resolve")

    def _schedule_ptr(self, ip: str) -> None:
        with self._lock:
            if ip in self._ptr_cache or ip in self._inflight:
                return
            self._inflight.add(ip)

        def _worker() -> None:
            host: str | None = None
            try:
                host, _, _ = socket.gethostbyaddr(ip)
            except Exception:
                host = None
            with self._lock:
                self._inflight.discard(ip)
                self._ptr_cache[ip] = host
                self._ptr_cache.move_to_end(ip)
                if len(self._ptr_cache) > 2000:
                    self._ptr_cache.popitem(last=False)

        self._executor.submit(_worker)

    def _resolve_ip(self, ip: str) -> tuple[str, str]:
        if self._dns_ip_lookup is not None:
            dom = self._dns_ip_lookup(ip)
            if dom:
                return dom, classify_domain(dom)

        with self._lock:
            has_cached = ip in self._ptr_cache
            ptr = self._ptr_cache.get(ip)

        if not has_cached:
            self._schedule_ptr(ip)
        elif ptr:
            svc = classify_domain(ptr)
            if svc in ("Unknown", ptr.split(".")[-2] + "." + ptr.split(".")[-1] if "." in ptr else ptr):
                # Prefer clean cloud label if PTR is generic ISP/cloud host
                cidr_svc = _classify_ip_prefix(ip)
                if cidr_svc != "External":
                    svc = cidr_svc
            return ptr, svc

        return ip, _classify_ip_prefix(ip)

    def snapshot(self, limit: int = 80) -> list[dict[str, Any]]:
        grouped: dict[tuple[str, str, str, int], dict[str, Any]] = {}

        if sys.platform != "win32":
            try:
                res = subprocess.run(
                    ["lsof", "-iTCP", "-sTCP:ESTABLISHED", "-n", "-P"],
                    capture_output=True,
                    text=True,
                    timeout=3,
                )
                for proc, remote_ip, remote_port, state_name in _parse_lsof_tcp(res.stdout):
                    if remote_ip.startswith(("0.", "127.")) or remote_ip == settings.router_host or remote_port == 0:
                        continue
                    host, service = self._resolve_ip(remote_ip)
                    service = _LOCAL_GAME_PROCESSES.get(proc.lower(), service)
                    key = (proc, service, host, remote_port)
                    entry = grouped.get(key)
                    if entry is None:
                        grouped[key] = {
                            "process": proc,
                            "service": service,
                            "host": host,
                            "remote_ip": remote_ip,
                            "port": remote_port,
                            "state": state_name,
                            "sockets": 1,
                        }
                    else:
                        entry["sockets"] += 1
            except Exception:
                return []
            items = sorted(
                grouped.values(),
                key=lambda x: (x["state"] != "ESTABLISHED", -x["sockets"], x["process"].lower(), x["host"]),
            )
            return items[:limit]

        size = wintypes.DWORD(0)
        _iphlpapi.GetExtendedTcpTable(None, ctypes.byref(size), False, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0)
        if size.value == 0:
            return []

        buf = ctypes.create_string_buffer(size.value + 64)
        err = _iphlpapi.GetExtendedTcpTable(buf, ctypes.byref(size), False, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0)
        if err != 0:
            return []

        num_entries = wintypes.DWORD.from_buffer_copy(buf, 0).value
        row_size = ctypes.sizeof(_MIB_TCPROW_OWNER_PID)
        pid_names = _get_pid_names()

        for i in range(num_entries):
            row = _MIB_TCPROW_OWNER_PID.from_buffer_copy(buf, 4 + i * row_size)
            state_name = _TCP_STATES.get(row.dwState, str(row.dwState))
            if state_name not in ("ESTABLISHED", "SYN_SENT", "CLOSE_WAIT"):
                continue

            remote_ip = socket.inet_ntoa(struct.pack("<I", row.dwRemoteAddr))
            if remote_ip.startswith(("0.", "127.")) or remote_ip == settings.router_host:
                continue

            remote_port = socket.ntohs(row.dwRemotePort & 0xFFFF)
            if remote_port == 0:
                continue

            proc = pid_names.get(int(row.dwOwningPid), f"PID {row.dwOwningPid}")
            host, service = self._resolve_ip(remote_ip)
            service = _LOCAL_GAME_PROCESSES.get(proc.lower(), service)
            key = (proc, service, host, remote_port)
            entry = grouped.get(key)
            if entry is None:
                grouped[key] = {
                    "process": proc,
                    "service": service,
                    "host": host,
                    "remote_ip": remote_ip,
                    "port": remote_port,
                    "state": state_name,
                    "sockets": 1,
                }
            else:
                entry["sockets"] += 1
                if state_name == "ESTABLISHED":
                    entry["state"] = "ESTABLISHED"

        items = sorted(
            grouped.values(),
            key=lambda x: (x["state"] != "ESTABLISHED", -x["sockets"], x["process"].lower(), x["host"]),
        )
        return items[:limit]

    def close(self) -> None:
        self._executor.shutdown(wait=False)


if __name__ == "__main__":
    import time

    tracker = LocalConnectionsTracker()
    _ = tracker.snapshot()
    time.sleep(1.2)
    conns = tracker.snapshot(limit=20)
    print(f"Active grouped connections: {len(conns)}")
    for c in conns:
        print(f"  {c['process']:<24} {c['service']:<18} {c['host']}:{c['port']} ({c['sockets']}x {c['state']})")
    tracker.close()
