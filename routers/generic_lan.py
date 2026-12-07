"""Universal LAN discovery adapter (works on any router without router credentials)."""

from __future__ import annotations

import ipaddress
import re
import socket
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from local_telemetry import detect_default_gateway, get_local_nic_bytes, get_local_wifi_phy, send_arp_ip
from routers.base import RouterAdapter, RouterCapabilities


def _parse_arp_table_output(text: str, local_ip: str, is_windows: bool) -> dict[str, str]:
    """Parse Windows or macOS/BSD `arp -a` output into IP -> normalized MAC."""
    found: dict[str, str] = {}
    in_iface = False
    for line in text.splitlines():
        if is_windows:
            if line.startswith("Interface:"):
                in_iface = local_ip in line
                continue
            if not in_iface:
                continue
            m = re.match(
                r"^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\s+(dynamic|static)",
                line,
            )
            if not m:
                continue
            ip, mac_raw = m.group(1), m.group(2)
            mac = mac_raw.replace("-", ":").upper()
        else:
            if "(incomplete)" in line.lower():
                continue
            m = re.search(r"\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9a-fA-F]{1,2}(?::[0-9a-fA-F]{1,2}){5})\b", line)
            if not m:
                continue
            ip, mac_raw = m.group(1), m.group(2)
            mac = ":".join(f"{int(p, 16):02X}" for p in mac_raw.split(":"))

        if (
            mac == "FF:FF:FF:FF:FF:FF"
            or mac.startswith("01:00:5E:")
            or ip.startswith(("224.", "239.", "255."))
        ):
            continue
        found[ip] = mac
    return found


class GenericLanAdapter(RouterAdapter):
    """Discovers LAN devices via Win32 SendARP, Windows ARP cache, and async reverse DNS."""

    adapter_name = "generic_lan"
    capabilities = RouterCapabilities(
        per_device_bandwidth=False,
        wifi_band_info=False,
        dsl_stats=False,
        traffic_monitor_toggle=False,
        dhcp_dns_control=False,
        radio_details=False,
    )

    def __init__(self, host: str = "auto") -> None:
        gw, local_ip = detect_default_gateway()
        self.host = gw if (not host or host == "auto") else host
        self._local_ip = local_ip if local_ip != "127.0.0.1" else self._detect_local_ip()
        self._start_ts = time.time()
        self._last_sweep_ts = 0.0
        self._sweeping = False
        self._sweep_lock = threading.Lock()
        self._arp_cache: dict[str, tuple[str, float]] = {}  # mac -> (ip, last_seen_ts)
        self._host_cache: dict[str, str] = {}
        self._inflight_hosts: set[str] = set()
        self._sweep_exec = ThreadPoolExecutor(max_workers=128, thread_name_prefix="arp-sweep")
        self._rdns_exec = ThreadPoolExecutor(max_workers=4, thread_name_prefix="lan-rdns")

    def _detect_local_ip(self) -> str:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect((self.host, 80))
                return s.getsockname()[0]
        except OSError:
            return "127.0.0.1"

    def _schedule_hostname(self, ip: str) -> None:
        if not ip or ip in self._host_cache or ip in self._inflight_hosts:
            return
        self._inflight_hosts.add(ip)

        def _worker() -> None:
            name = ""
            try:
                fqdn, _, _ = socket.gethostbyaddr(ip)
                name = fqdn.split(".")[0] if fqdn else ""
            except Exception:
                name = ""
            finally:
                self._host_cache[ip] = name
                self._inflight_hosts.discard(ip)

        self._rdns_exec.submit(_worker)

    def _read_arp_table(self, now: float) -> dict[str, str]:
        """Parse `arp -a` for the active local interface IP -> MAC."""
        try:
            res = subprocess.run(
                ["arp", "-a"],
                capture_output=True,
                text=True,
                timeout=3,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            found = _parse_arp_table_output(res.stdout, self._local_ip, sys.platform == "win32")
            for ip, mac in found.items():
                self._arp_cache[mac] = (ip, now)
            return found
        except Exception:
            return {}

    def _sweep_subnet(self) -> None:
        try:
            if not self._local_ip or self._local_ip.startswith("127."):
                return
            try:
                net = ipaddress.IPv4Network(f"{self._local_ip}/24", strict=False)
            except ValueError:
                return

            targets = [str(ip) for ip in net.hosts() if str(ip) not in (self.host, self._local_ip)]
            futs = {self._sweep_exec.submit(send_arp_ip, ip): ip for ip in targets}
            now = time.time()
            for fut, ip in futs.items():
                try:
                    mac = fut.result(timeout=4.0)
                except Exception:
                    mac = None
                if mac:
                    self._arp_cache[mac] = (ip, now)
                    self._schedule_hostname(ip)
        finally:
            with self._sweep_lock:
                self._sweeping = False
                self._last_sweep_ts = time.time()

    def _trigger_sweep_async(self) -> None:
        with self._sweep_lock:
            if self._sweeping or (time.time() - self._last_sweep_ts < 30.0):
                return
            self._sweeping = True
        threading.Thread(target=self._sweep_subnet, name="lan-sweep", daemon=True).start()

    def poll(self) -> dict[str, Any]:
        now = time.time()
        self._local_ip = self._detect_local_ip()
        self._trigger_sweep_async()
        self._read_arp_table(now)

        # Ensure This PC is always present with exact MAC & hostname
        phy = get_local_wifi_phy()
        local_mac = phy.get("mac") or get_local_nic_bytes().get("mac")
        local_hostname = socket.gethostname()
        if local_mac and self._local_ip and not self._local_ip.startswith("127."):
            self._arp_cache[local_mac] = (self._local_ip, now)
            self._host_cache[self._local_ip] = local_hostname

        hosts: list[dict[str, str]] = []
        for mac, (ip, last_ts) in list(self._arp_cache.items()):
            if ip == self.host:
                continue
            if now - last_ts > 90.0:
                continue
            self._schedule_hostname(ip)
            hostname = self._host_cache.get(ip) or ("This PC" if mac == local_mac else "Unknown")
            conn_type = "1" if (mac == local_mac and phy.get("state") == "connected") else "0"
            hosts.append({
                "IPAddress": ip,
                "MACAddress": mac,
                "hostName": hostname,
                "active": "1",
                "X_TP_ConnType": conn_type,
                "leaseTimeRemaining": "0",
            })

        return {
            "timestamp": now,
            "hosts": hosts,
            "assoc_devs": [],
            "wlans": [],
            "stat_cfg": {},
            "traffic_monitor_enabled": False,
            "dsl_cfg": [],
            "wan_ppp": [],
            "dsl_stats": {},
            "device_info": {
                "modelName": "Universal LAN Mode",
                "hardwareVersion": "Any Router",
                "softwareVersion": "ARP + DNS Discovery",
                "upTime": str(int(now - self._start_ts)),
            },
            "dhcp_cfg": {},
            "if_sts": [],
            "stat_entries": [],
        }

    def logout(self) -> None:
        self._sweep_exec.shutdown(wait=False)
        self._rdns_exec.shutdown(wait=False)
