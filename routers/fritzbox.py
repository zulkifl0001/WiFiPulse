"""AVM FRITZ!Box TR-064 HTTP Digest adapter."""

from __future__ import annotations

import threading
import xml.etree.ElementTree as ET
from typing import Any

import requests
import urllib3
from requests.auth import HTTPDigestAuth

from routers.base import RouterAdapter, RouterCapabilities, empty_poll_snapshot, normalize_mac

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


def _tr064_envelope(service: str, action: str, params: dict[str, str]) -> bytes:
    inner = "".join(f"<{k}>{v}</{k}>" for k, v in params.items())
    xml_str = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<s:Envelope s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/" '
        'xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">'
        "<s:Body>"
        f'<u:{action} xmlns:u="{service}">{inner}</u:{action}>'
        "</s:Body></s:Envelope>"
    )
    return xml_str.encode("utf-8")


def _extract_xml_tags(xml_text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return out
    for el in root.iter():
        tag = el.tag.split("}")[-1]
        if el.text is not None and el.text.strip():
            out[tag] = el.text.strip()
    return out


class FritzBoxAdapter(RouterAdapter):
    """Adapter for AVM FRITZ!Box routers via TR-064 on port 49000 / 49443."""

    adapter_name = "fritzbox"
    capabilities = RouterCapabilities(
        wifi_band_info=True,
        access_control=True,
    )

    def __init__(self, host: str, username: str = "admin", password: str = "", timeout: float = 5.0) -> None:
        self.host = host
        self.username = username or "admin"
        self.password = password
        self.timeout = timeout
        self.base_url = f"http://{host}:49000"
        self._lock = threading.Lock()
        self._session = requests.Session()
        self._auth = HTTPDigestAuth(self.username, self.password)
        self._mac_to_ip: dict[str, str] = {}
        self._banned: dict[str, str] = {}

    def _tr064_post_unlocked(self, path: str, service: str, action: str, params: dict[str, str] | None = None) -> dict[str, str]:
        resp = self._session.post(
            f"{self.base_url}{path}",
            data=_tr064_envelope(service, action, params or {}),
            headers={
                "Content-Type": 'text/xml; charset="utf-8"',
                "SOAPAction": f"{service}#{action}",
            },
            auth=self._auth,
            timeout=self.timeout,
            verify=False,
        )
        resp.raise_for_status()
        return _extract_xml_tags(resp.text)

    def _login_unlocked(self) -> None:
        last_err: Exception | None = None
        for base in (f"http://{self.host}:49000", f"https://{self.host}:49443"):
            self.base_url = base
            try:
                out = self._tr064_post_unlocked(
                    "/upnp/control/hosts",
                    "urn:dslforum-org:service:Hosts:1",
                    "GetHostNumberOfEntries",
                )
                if "NewHostNumberOfEntries" in out:
                    return
            except Exception as exc:
                last_err = exc
        raise RuntimeError(f"FRITZ!Box TR-064 login failed: {last_err or 'unreachable'}")

    def login(self) -> None:
        with self._lock:
            self._login_unlocked()

    def poll(self) -> dict[str, Any]:
        with self._lock:
            cnt_out = self._tr064_post_unlocked(
                "/upnp/control/hosts",
                "urn:dslforum-org:service:Hosts:1",
                "GetHostNumberOfEntries",
            )
            total = min(64, int(cnt_out.get("NewHostNumberOfEntries") or 0))
            hosts: list[dict[str, str]] = []
            for idx in range(total):
                entry = self._tr064_post_unlocked(
                    "/upnp/control/hosts",
                    "urn:dslforum-org:service:Hosts:1",
                    "GetGenericHostEntry",
                    {"NewIndex": str(idx)},
                )
                if entry.get("NewActive") != "1":
                    continue
                try:
                    mac = normalize_mac(entry.get("NewMACAddress") or "")
                except ValueError:
                    continue
                ip = entry.get("NewIPAddress") or ""
                if ip:
                    self._mac_to_ip[mac] = ip
                iface = (entry.get("NewInterfaceType") or "").lower()
                conn_type = "1" if "802.11" in iface or "wlan" in iface else "0"
                hosts.append({
                    "IPAddress": ip,
                    "MACAddress": mac,
                    "hostName": entry.get("NewHostName") or "Unknown",
                    "active": "1",
                    "X_TP_ConnType": conn_type,
                    "leaseTimeRemaining": "0",
                })
            return empty_poll_snapshot(model_name="FRITZ!Box", hosts=hosts)

    def get_banned_devices(self) -> list[dict[str, Any]]:
        with self._lock:
            return [{"mac": m, "name": n} for m, n in self._banned.items()]

    def _set_wan_block_unlocked(self, mac: str, disallow: bool, name: str = "Device") -> dict[str, Any]:
        norm = normalize_mac(mac)
        ip = self._mac_to_ip.get(norm)
        if not ip:
            return {"ok": False, "error": f"No IPv4 address cached for {norm} yet"}
        self._tr064_post_unlocked(
            "/upnp/control/x_hostfilter",
            "urn:dslforum-org:service:X_AVM-DE_HostFilter:1",
            "DisallowWANAccessByIP",
            {"NewIPv4Address": ip, "NewDisallow": "1" if disallow else "0"},
        )
        if disallow:
            self._banned[norm] = name or norm
        else:
            self._banned.pop(norm, None)
        return {"ok": True, "mac": norm}

    def ban_device(self, mac: str, name: str = "") -> dict[str, Any]:
        with self._lock:
            return self._set_wan_block_unlocked(mac, True, name=name)

    def unban_device(self, mac: str) -> dict[str, Any]:
        with self._lock:
            return self._set_wan_block_unlocked(mac, False)

    def logout(self) -> None:
        with self._lock:
            self._session.close()
