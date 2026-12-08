"""Base router adapter interface and capability flags."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
import re
import time
from typing import Any


def normalize_mac(mac: str) -> str:
    """Validate and normalize a MAC address to uppercase AA:BB:CC:DD:EE:FF."""
    clean = (mac or "").replace("-", ":").upper().strip()
    if not re.match(r"^(?:[0-9A-F]{2}:){5}[0-9A-F]{2}$", clean):
        raise ValueError(f"Invalid MAC address: {mac}")
    if clean in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"):
        raise ValueError(f"Refusing reserved MAC: {mac}")
    return clean


def empty_poll_snapshot(
    *,
    model_name: str,
    sw_version: str = "",
    hosts: list[dict[str, str]] | None = None,
    assoc_devs: list[dict[str, str]] | None = None,
    stat_entries: list[dict[str, str]] | None = None,
    dhcp_dns: str = "",
    uptime: int = 0,
) -> dict[str, Any]:
    """Build a normalized poll() payload matching NetworkMonitor expectations."""
    return {
        "timestamp": time.time(),
        "hosts": hosts or [],
        "assoc_devs": assoc_devs or [],
        "wlans": [],
        "stat_cfg": {"enable": "1" if stat_entries else "0"},
        "traffic_monitor_enabled": bool(stat_entries),
        "dsl_cfg": [],
        "wan_ppp": [],
        "dsl_stats": {},
        "device_info": {
            "modelName": model_name,
            "softwareVersion": sw_version,
            "upTime": str(uptime),
        },
        "dhcp_cfg": {"DNSServers": dhcp_dns},
        "if_sts": [],
        "stat_entries": stat_entries or [],
    }


@dataclass(frozen=True)
class RouterCapabilities:
    per_device_bandwidth: bool = False
    wifi_band_info: bool = False
    dsl_stats: bool = False
    traffic_monitor_toggle: bool = False
    dhcp_dns_control: bool = False
    radio_details: bool = False
    access_control: bool = False
    native_kick: bool = False
    bandwidth_control: bool = False
    guest_wifi: bool = False


class RouterAdapter(ABC):
    """Abstract interface implemented by router-specific and generic LAN adapters."""

    adapter_name: str = "base"
    host: str = "192.168.1.1"
    capabilities: RouterCapabilities = RouterCapabilities()

    @abstractmethod
    def poll(self) -> dict[str, Any]:
        """Return a normalized telemetry snapshot dict."""

    def login(self) -> None:
        return None

    def set_traffic_monitor(self, enabled: bool) -> bool:
        return False

    def set_lan_dhcp_dns(self, primary: str, secondary: str = "") -> tuple[bool, str, str | None]:
        return False, "", "Not supported by this router adapter"

    def ensure_dhcp_reservation(self, mac: str, ip: str) -> bool:
        return False

    def get_banned_devices(self) -> list[dict[str, Any]]:
        return []

    def ban_device(self, mac: str, name: str = "") -> dict[str, Any]:
        return {"ok": False, "error": "Router MAC blocking is not supported in Universal LAN Mode"}

    def unban_device(self, mac: str) -> dict[str, Any]:
        return {"ok": False, "error": "Router MAC blocking is not supported in Universal LAN Mode"}

    def kick_device_native(self, mac: str) -> dict[str, Any] | None:
        return None

    def ban_devices_batch(self, items: list[tuple[str, str]]) -> dict[str, Any]:
        banned: list[str] = []
        errors: list[str] = []
        for mac, name in items:
            res = self.ban_device(mac, name=name)
            if res.get("ok"):
                banned.append(res.get("mac") or mac)
            else:
                errors.append(str(res.get("error") or f"Failed to ban {mac}"))
        return {"ok": len(banned) > 0, "banned": banned, "errors": errors}

    def unban_devices_batch(self, macs: list[str]) -> dict[str, Any]:
        unbanned: list[str] = []
        errors: list[str] = []
        for mac in macs:
            res = self.unban_device(mac)
            if res.get("ok"):
                unbanned.append(res.get("mac") or mac)
            else:
                errors.append(str(res.get("error") or f"Failed to unban {mac}"))
        return {"ok": len(errors) == 0, "unbanned": unbanned, "errors": errors}

    def bounce_wifi_radios(self) -> dict[str, Any]:
        return {"ok": False, "error": "Wi-Fi radio bounce is not supported by this router adapter"}

    def get_bandwidth_control(self) -> dict[str, Any]:
        return {"supported": False, "enabled": False, "up_total_kbps": 0, "down_total_kbps": 0, "rules": []}

    def set_device_bandwidth_cap(
        self,
        ip: str,
        down_max_kbps: int,
        up_max_kbps: int,
        *,
        mac: str = "",
        precedence: int = 5,
    ) -> dict[str, Any]:
        return {"ok": False, "error": "Bandwidth throttling is not supported by this router adapter"}

    def remove_device_bandwidth_cap(self, ip: str) -> dict[str, Any]:
        return {"ok": False, "error": "Bandwidth throttling is not supported by this router adapter"}

    def get_guest_wifi(self) -> dict[str, Any]:
        return {"supported": False, "enabled": False}

    def set_guest_wifi(
        self,
        *,
        enabled: bool,
        ssid: str = "",
        password: str = "",
        down_kbps: int = 0,
        up_kbps: int = 0,
        isolate_clients: bool = True,
        allow_lan: bool = False,
    ) -> dict[str, Any]:
        return {"ok": False, "error": "Guest Wi-Fi control is not supported by this router adapter"}

    def logout(self) -> None:
        return None
