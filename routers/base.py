"""Base router adapter interface and capability flags."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class RouterCapabilities:
    per_device_bandwidth: bool = False
    wifi_band_info: bool = False
    dsl_stats: bool = False
    traffic_monitor_toggle: bool = False
    dhcp_dns_control: bool = False
    radio_details: bool = False


class RouterAdapter(ABC):
    """Abstract interface implemented by router-specific and generic LAN adapters."""

    adapter_name: str = "base"
    host: str = "192.168.1.1"
    capabilities: RouterCapabilities = RouterCapabilities()

    @abstractmethod
    def poll(self) -> dict[str, Any]:
        """Return a normalized telemetry snapshot dict."""

    def set_traffic_monitor(self, enabled: bool) -> bool:
        return False

    def set_lan_dhcp_dns(self, primary: str, secondary: str = "") -> tuple[bool, str, str | None]:
        return False, "", "Not supported by this router adapter"

    def ensure_dhcp_reservation(self, mac: str, ip: str) -> bool:
        return False

    def logout(self) -> None:
        return None
