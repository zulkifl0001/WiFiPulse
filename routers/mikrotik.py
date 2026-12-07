"""MikroTik RouterOS v7 REST API router adapter."""

from __future__ import annotations

import threading
from typing import Any

import requests
import urllib3
from requests.auth import HTTPBasicAuth

from routers.base import RouterAdapter, RouterCapabilities, empty_poll_snapshot, normalize_mac

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class MikroTikAdapter(RouterAdapter):
    """Adapter for MikroTik routers running RouterOS v7 REST API (/rest)."""

    adapter_name = "mikrotik"
    capabilities = RouterCapabilities(
        wifi_band_info=True,
        dhcp_dns_control=True,
        access_control=True,
    )

    def __init__(self, host: str, username: str = "admin", password: str = "", timeout: float = 5.0) -> None:
        self.host = host
        self.username = username or "admin"
        self.password = password
        self.timeout = timeout
        self.rest_url = f"http://{host}/rest"
        self._lock = threading.Lock()
        self._session = requests.Session()
        self._auth = HTTPBasicAuth(self.username, self.password)

    def _req_unlocked(self, method: str, path: str, json_body: dict[str, Any] | None = None) -> Any:
        resp = self._session.request(
            method,
            f"{self.rest_url}{path}",
            json=json_body,
            auth=self._auth,
            timeout=self.timeout,
            verify=False,
        )
        resp.raise_for_status()
        if not resp.text.strip():
            return {}
        return resp.json()

    def _login_unlocked(self) -> None:
        last_err: Exception | None = None
        for scheme in ("http", "https"):
            self.rest_url = f"{scheme}://{self.host}/rest"
            try:
                res = self._req_unlocked("GET", "/system/resource")
                if isinstance(res, dict) and ("version" in res or "board-name" in res):
                    return
            except Exception as exc:
                last_err = exc
        raise RuntimeError(f"MikroTik REST login failed: {last_err or 'unreachable'}")

    def login(self) -> None:
        with self._lock:
            self._login_unlocked()

    def poll(self) -> dict[str, Any]:
        with self._lock:
            res_info = self._req_unlocked("GET", "/system/resource")
            leases = self._req_unlocked("GET", "/ip/dhcp-server/lease")
            if not isinstance(leases, list):
                leases = []
            hosts: list[dict[str, str]] = []
            for item in leases:
                if item.get("status") not in ("bound", None, ""):
                    continue
                try:
                    mac = normalize_mac(str(item.get("mac-address") or ""))
                except ValueError:
                    continue
                hosts.append({
                    "IPAddress": str(item.get("address") or ""),
                    "MACAddress": mac,
                    "hostName": str(item.get("host-name") or "Unknown"),
                    "active": "1",
                    "X_TP_ConnType": "0",
                    "leaseTimeRemaining": "0",
                })
            model = str(res_info.get("board-name") or "MikroTik RouterOS") if isinstance(res_info, dict) else "MikroTik RouterOS"
            fw = str(res_info.get("version") or "") if isinstance(res_info, dict) else ""
            return empty_poll_snapshot(model_name=model, sw_version=fw, hosts=hosts)

    def _get_banned_unlocked(self) -> list[dict[str, Any]]:
        rules = self._req_unlocked("GET", "/ip/firewall/filter")
        if not isinstance(rules, list):
            return []
        out: list[dict[str, Any]] = []
        for r in rules:
            comment = str(r.get("comment") or "")
            if comment.startswith("wifipulse-ban:") and r.get("src-mac-address"):
                try:
                    mac = normalize_mac(str(r["src-mac-address"]))
                except ValueError:
                    continue
                out.append({
                    "mac": mac,
                    "name": comment.split(":", 1)[1] or mac,
                    "id": str(r.get(".id") or ""),
                })
        return out

    def get_banned_devices(self) -> list[dict[str, Any]]:
        with self._lock:
            try:
                return self._get_banned_unlocked()
            except Exception:
                return []

    def ban_device(self, mac: str, name: str = "") -> dict[str, Any]:
        norm = normalize_mac(mac)
        clean_name = (name or norm).replace("\r", "").replace("\n", "").strip()[:24] or norm
        with self._lock:
            existing = self._get_banned_unlocked()
            if any(b["mac"] == norm for b in existing):
                return {"ok": True, "already_banned": True, "mac": norm}
            self._req_unlocked(
                "PUT",
                "/ip/firewall/filter",
                {
                    "chain": "forward",
                    "action": "drop",
                    "src-mac-address": norm,
                    "comment": f"wifipulse-ban:{clean_name}",
                },
            )
            return {"ok": True, "mac": norm}

    def unban_device(self, mac: str) -> dict[str, Any]:
        norm = normalize_mac(mac)
        with self._lock:
            existing = self._get_banned_unlocked()
            removed = 0
            for item in existing:
                if item["mac"] == norm and item.get("id"):
                    self._req_unlocked("DELETE", f"/ip/firewall/filter/{item['id']}")
                    removed += 1
            return {"ok": True, "mac": norm, "removed": removed}

    def set_lan_dhcp_dns(self, primary: str, secondary: str = "") -> tuple[bool, str, str | None]:
        dns_str = ",".join(x for x in (primary, secondary) if x)
        with self._lock:
            try:
                nets = self._req_unlocked("GET", "/ip/dhcp-server/network")
                if not isinstance(nets, list) or not nets or not nets[0].get(".id"):
                    return False, "", "No DHCP server network found on MikroTik"
                nid = nets[0][".id"]
                self._req_unlocked("PATCH", f"/ip/dhcp-server/network/{nid}", {"dns-server": dns_str})
                return True, dns_str, None
            except Exception as exc:
                return False, "", str(exc)

    def logout(self) -> None:
        with self._lock:
            self._session.close()
