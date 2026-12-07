"""Ubiquiti UniFi OS / Network Controller adapter."""

from __future__ import annotations

import threading
from typing import Any

import requests
import urllib3

from routers.base import RouterAdapter, RouterCapabilities, empty_poll_snapshot, normalize_mac

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class UniFiAdapter(RouterAdapter):
    """Adapter for Ubiquiti UniFi OS (UDM/UCG) and standalone UniFi Network Controllers."""

    adapter_name = "unifi"
    capabilities = RouterCapabilities(
        per_device_bandwidth=True,
        wifi_band_info=True,
        access_control=True,
        native_kick=True,
    )

    def __init__(self, host: str, username: str = "admin", password: str = "", timeout: float = 5.0) -> None:
        self.host = host
        self.username = username or "admin"
        self.password = password
        self.timeout = timeout
        self.base_url = f"https://{host}"
        self.api_prefix = "/proxy/network/api/s/default"
        self._lock = threading.Lock()
        self._session = requests.Session()
        self._csrf_token = ""
        self._authenticated = False

    def _login_unlocked(self) -> None:
        self._session.close()
        self._session = requests.Session()
        self._csrf_token = ""
        self._authenticated = False

        payload = {"username": self.username, "password": self.password}
        candidates = (
            (f"https://{self.host}", "/api/auth/login", "/proxy/network/api/s/default"),
            (f"https://{self.host}:8443", "/api/login", "/api/s/default"),
        )
        last_err: Exception | None = None
        for base, login_path, prefix in candidates:
            try:
                resp = self._session.post(
                    f"{base}{login_path}",
                    json=payload,
                    timeout=self.timeout,
                    verify=False,
                )
                if resp.status_code == 200:
                    self.base_url = base
                    self.api_prefix = prefix
                    self._csrf_token = resp.headers.get("X-CSRF-Token", "")
                    self._authenticated = True
                    return
            except Exception as exc:
                last_err = exc
        raise RuntimeError(f"UniFi login failed: {last_err or 'invalid credentials'}")

    def login(self) -> None:
        with self._lock:
            self._login_unlocked()

    def _req_unlocked(self, method: str, path: str, json_body: dict[str, Any] | None = None) -> dict[str, Any]:
        if not self._authenticated:
            self._login_unlocked()
        headers = {"X-CSRF-Token": self._csrf_token} if self._csrf_token else {}
        url = f"{self.base_url}{self.api_prefix}{path}"
        resp = self._session.request(method, url, json=json_body, headers=headers, timeout=self.timeout, verify=False)
        if resp.status_code in (401, 403):
            self._login_unlocked()
            headers = {"X-CSRF-Token": self._csrf_token} if self._csrf_token else {}
            url = f"{self.base_url}{self.api_prefix}{path}"
            resp = self._session.request(method, url, json=json_body, headers=headers, timeout=self.timeout, verify=False)
        resp.raise_for_status()
        return resp.json()

    def poll(self) -> dict[str, Any]:
        with self._lock:
            out = self._req_unlocked("GET", "/stat/sta")
            hosts: list[dict[str, str]] = []
            stat_entries: list[dict[str, str]] = []
            for st in (out.get("data") or []):
                try:
                    mac = normalize_mac(str(st.get("mac") or ""))
                except ValueError:
                    continue
                is_wired = bool(st.get("is_wired"))
                radio = str(st.get("radio") or "").lower()
                conn_type = "0" if is_wired else ("3" if radio in ("na", "6e") else "1")
                name = str(st.get("name") or st.get("hostname") or "Unknown")
                ip = str(st.get("ip") or "")
                hosts.append({
                    "IPAddress": ip,
                    "MACAddress": mac,
                    "hostName": name,
                    "active": "1",
                    "X_TP_ConnType": conn_type,
                    "leaseTimeRemaining": "0",
                })
                stat_entries.append({
                    "macAddress": mac,
                    "ipAddress": ip,
                    "totalBytesTx": str(int(st.get("tx_bytes") or 0)),
                    "totalBytesRx": str(int(st.get("rx_bytes") or 0)),
                })
            return empty_poll_snapshot(model_name="UniFi Gateway", hosts=hosts, stat_entries=stat_entries)

    def get_banned_devices(self) -> list[dict[str, Any]]:
        with self._lock:
            try:
                out = self._req_unlocked("GET", "/rest/user")
                banned: list[dict[str, Any]] = []
                for u in (out.get("data") or []):
                    if u.get("blocked"):
                        try:
                            mac = normalize_mac(str(u.get("mac") or ""))
                        except ValueError:
                            continue
                        banned.append({"mac": mac, "name": str(u.get("name") or u.get("hostname") or mac)})
                return banned
            except Exception:
                return []

    def ban_device(self, mac: str, name: str = "") -> dict[str, Any]:
        norm = normalize_mac(mac)
        with self._lock:
            self._req_unlocked("POST", "/cmd/stamgr", {"cmd": "block-sta", "mac": norm.lower()})
            return {"ok": True, "mac": norm}

    def unban_device(self, mac: str) -> dict[str, Any]:
        norm = normalize_mac(mac)
        with self._lock:
            self._req_unlocked("POST", "/cmd/stamgr", {"cmd": "unblock-sta", "mac": norm.lower()})
            return {"ok": True, "mac": norm}

    def kick_device_native(self, mac: str) -> dict[str, Any] | None:
        norm = normalize_mac(mac)
        with self._lock:
            self._req_unlocked("POST", "/cmd/stamgr", {"cmd": "kick-sta", "mac": norm.lower()})
            return {"ok": True, "mac": norm, "kicking_sec": 5}

    def logout(self) -> None:
        with self._lock:
            self._authenticated = False
            self._session.close()
