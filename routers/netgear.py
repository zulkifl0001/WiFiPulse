"""NETGEAR Nighthawk / Orbi SOAP router adapter."""

from __future__ import annotations

import threading
import xml.etree.ElementTree as ET
from typing import Any

import requests
import urllib3

from routers.base import RouterAdapter, RouterCapabilities, empty_poll_snapshot, normalize_mac

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


def _soap_envelope(service: str, action: str, params: dict[str, str]) -> bytes:
    inner = "".join(f"<{k}>{v}</{k}>" for k, v in params.items())
    xml_str = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" '
        'soap:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">'
        "<soap:Body>"
        f'<m:{action} xmlns:m="{service}">{inner}</m:{action}>'
        "</soap:Body></soap:Envelope>"
    )
    return xml_str.encode("utf-8")


def _parse_netgear_attach_xml(xml_text: str) -> list[dict[str, str]]:
    """Parse NETGEAR GetAttachDevice2 XML response into device dicts."""
    devices: list[dict[str, str]] = []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return devices
    for dev in root.iter("Device"):
        entry: dict[str, str] = {}
        for child in dev:
            tag = child.tag.split("}")[-1]
            entry[tag] = (child.text or "").strip()
        if entry.get("MAC") or entry.get("IP"):
            devices.append(entry)
    return devices


class NetgearAdapter(RouterAdapter):
    """Adapter for NETGEAR Nighthawk / Orbi routers via SOAP on port 5000 / 5043."""

    adapter_name = "netgear"
    capabilities = RouterCapabilities(
        wifi_band_info=True,
        access_control=True,
    )

    def __init__(self, host: str, username: str = "admin", password: str = "", timeout: float = 5.0) -> None:
        self.host = host
        self.username = username or "admin"
        self.password = password
        self.timeout = timeout
        self.soap_url = f"http://{host}:5000/soap/server_sa/"
        self._lock = threading.Lock()
        self._session = requests.Session()
        self._authenticated = False
        self._banned: dict[str, str] = {}

    def _soap_post_unlocked(self, service: str, action: str, params: dict[str, str] | None = None) -> str:
        headers = {
            "Content-Type": 'text/xml; charset="utf-8"',
            "SOAPAction": f"{service}#{action}",
        }
        resp = self._session.post(
            self.soap_url,
            data=_soap_envelope(service, action, params or {}),
            headers=headers,
            timeout=self.timeout,
            verify=False,
        )
        resp.raise_for_status()
        if "<ResponseCode>401</ResponseCode>" in resp.text:
            raise RuntimeError("NETGEAR SOAP authentication failed (401)")
        return resp.text

    def _login_unlocked(self) -> None:
        self._authenticated = False
        last_err: Exception | None = None
        candidates = (
            f"http://{self.host}:5000/soap/server_sa/",
            f"http://{self.host}/soap/server_sa/",
            f"https://{self.host}:5043/soap/server_sa/",
        )
        for url in candidates:
            self.soap_url = url
            try:
                text = self._soap_post_unlocked(
                    "urn:NETGEAR-ROUTER:service:DeviceConfig:1",
                    "SOAPLogin",
                    {"NewUsername": self.username, "NewPassword": self.password},
                )
                if "<ResponseCode>000</ResponseCode>" in text or "SOAPLoginResponse" in text:
                    self._authenticated = True
                    return
            except Exception as exc:
                last_err = exc
        raise RuntimeError(f"NETGEAR SOAP login failed: {last_err or 'unreachable'}")

    def login(self) -> None:
        with self._lock:
            self._login_unlocked()

    def poll(self) -> dict[str, Any]:
        with self._lock:
            if not self._authenticated:
                self._login_unlocked()
            xml_text = self._soap_post_unlocked("urn:NETGEAR-ROUTER:service:DeviceInfo:1", "GetAttachDevice2")
            parsed = _parse_netgear_attach_xml(xml_text)
            hosts: list[dict[str, str]] = []
            for d in parsed:
                try:
                    mac = normalize_mac(d.get("MAC") or "")
                except ValueError:
                    continue
                ctype_raw = (d.get("ConnectionType") or "").lower()
                conn_type = "3" if "5g" in ctype_raw else ("1" if ("2.4" in ctype_raw or "wireless" in ctype_raw) else "0")
                allow = (d.get("AllowOrBlock") or "").lower()
                name = d.get("Name") or "Unknown"
                if allow == "block":
                    self._banned[mac] = name
                elif allow == "allow":
                    self._banned.pop(mac, None)
                hosts.append({
                    "IPAddress": d.get("IP") or "",
                    "MACAddress": mac,
                    "hostName": name,
                    "active": "0" if allow == "block" else "1",
                    "X_TP_ConnType": conn_type,
                    "leaseTimeRemaining": "0",
                })
            return empty_poll_snapshot(model_name="NETGEAR Router", hosts=hosts)

    def get_banned_devices(self) -> list[dict[str, Any]]:
        with self._lock:
            return [{"mac": m, "name": n} for m, n in self._banned.items()]

    def _set_block_unlocked(self, mac: str, block: bool, name: str = "Device") -> dict[str, Any]:
        norm = normalize_mac(mac)
        if not self._authenticated:
            self._login_unlocked()
        svc = "urn:NETGEAR-ROUTER:service:DeviceConfig:1"
        self._soap_post_unlocked(svc, "ConfigurationStarted", {"NewSessionID": "A7D88AE69687E58D9A00"})
        try:
            self._soap_post_unlocked(
                svc,
                "SetBlockDeviceByMAC",
                {"NewAllowOrBlock": "Block" if block else "Allow", "NewMACAddress": norm},
            )
        finally:
            try:
                self._soap_post_unlocked(svc, "ConfigurationFinished", {"NewStatus": "ChangesApplied"})
            except Exception:
                pass
        if block:
            self._banned[norm] = name or norm
        else:
            self._banned.pop(norm, None)
        return {"ok": True, "mac": norm}

    def ban_device(self, mac: str, name: str = "") -> dict[str, Any]:
        with self._lock:
            return self._set_block_unlocked(mac, True, name=name)

    def unban_device(self, mac: str) -> dict[str, Any]:
        with self._lock:
            return self._set_block_unlocked(mac, False)

    def logout(self) -> None:
        with self._lock:
            self._authenticated = False
            self._session.close()
