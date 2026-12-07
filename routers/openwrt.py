"""OpenWrt / GL.iNet ubus JSON-RPC router adapter."""

from __future__ import annotations

import threading
from typing import Any

import requests
import urllib3

from routers.base import RouterAdapter, RouterCapabilities, empty_poll_snapshot, normalize_mac

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

_NULL_SESSION = "00000000000000000000000000000000"


class OpenWrtAdapter(RouterAdapter):
    """Adapter for OpenWrt (and OpenWrt-based firmware such as GL.iNet) via /ubus JSON-RPC."""

    adapter_name = "openwrt"
    capabilities = RouterCapabilities(
        per_device_bandwidth=True,
        wifi_band_info=True,
        dhcp_dns_control=True,
        access_control=True,
    )

    def __init__(self, host: str, username: str = "root", password: str = "", timeout: float = 5.0) -> None:
        self.host = host
        self.username = username or "root"
        self.password = password
        self.timeout = timeout
        self.ubus_url = f"http://{host}/ubus"
        self._lock = threading.Lock()
        self._session = requests.Session()
        self._rpc_session: str | None = None
        self._req_id = 0

    def _rpc_unlocked(self, sid: str, obj: str, method: str, params: dict[str, Any]) -> Any:
        self._req_id += 1
        resp = self._session.post(
            self.ubus_url,
            json={
                "jsonrpc": "2.0",
                "id": self._req_id,
                "method": "call",
                "params": [sid, obj, method, params],
            },
            timeout=self.timeout,
            verify=False,
        )
        resp.raise_for_status()
        body = resp.json()
        res = body.get("result")
        if not isinstance(res, list) or not res or res[0] != 0:
            code = res[0] if isinstance(res, list) and res else body.get("error")
            raise RuntimeError(f"ubus {obj}.{method} failed ({code})")
        return res[1] if len(res) > 1 else {}

    def _login_unlocked(self) -> None:
        self._rpc_session = None
        last_err: Exception | None = None
        for scheme in ("http", "https"):
            url = f"{scheme}://{self.host}/ubus"
            self.ubus_url = url
            try:
                out = self._rpc_unlocked(
                    _NULL_SESSION,
                    "session",
                    "login",
                    {"username": self.username, "password": self.password},
                )
                sid = out.get("ubus_rpc_session") if isinstance(out, dict) else None
                if sid:
                    self._rpc_session = str(sid)
                    return
            except Exception as exc:
                last_err = exc
        raise RuntimeError(f"OpenWrt ubus login failed: {last_err or 'invalid credentials'}")

    def login(self) -> None:
        with self._lock:
            self._login_unlocked()

    def _call_unlocked(self, obj: str, method: str, params: dict[str, Any] | None = None) -> Any:
        if not self._rpc_session:
            self._login_unlocked()
        try:
            return self._rpc_unlocked(self._rpc_session or _NULL_SESSION, obj, method, params or {})
        except Exception:
            self._login_unlocked()
            return self._rpc_unlocked(self._rpc_session or _NULL_SESSION, obj, method, params or {})

    def poll(self) -> dict[str, Any]:
        with self._lock:
            hints = self._call_unlocked("luci-rpc", "getHostHints", {})
            if not isinstance(hints, dict):
                hints = {}

            wl_macs: dict[str, dict[str, Any]] = {}
            stat_entries: list[dict[str, str]] = []
            try:
                devs_out = self._call_unlocked("iwinfo", "devices", {})
                for ifname in (devs_out.get("devices") or []):
                    assoc = self._call_unlocked("iwinfo", "assoclist", {"device": ifname})
                    info = self._call_unlocked("iwinfo", "info", {"device": ifname})
                    freq = int(info.get("frequency") or 0) if isinstance(info, dict) else 0
                    is_5g = freq >= 4900
                    for st in (assoc.get("results") or []):
                        try:
                            mac = normalize_mac(str(st.get("mac") or ""))
                        except ValueError:
                            continue
                        wl_macs[mac] = {"is_5g": is_5g}
                        rx_b = int(((st.get("rx") or {}).get("bytes")) or 0)
                        tx_b = int(((st.get("tx") or {}).get("bytes")) or 0)
                        stat_entries.append({
                            "macAddress": mac,
                            "ipAddress": "",
                            "totalBytesTx": str(tx_b),
                            "totalBytesRx": str(rx_b),
                        })
            except Exception:
                pass

            hosts: list[dict[str, str]] = []
            for raw_mac, info in hints.items():
                if not isinstance(info, dict):
                    continue
                try:
                    mac = normalize_mac(raw_mac)
                except ValueError:
                    continue
                ipaddrs = info.get("ipaddrs") or []
                ip = str(ipaddrs[0]) if ipaddrs else ""
                name = str(info.get("name") or "Unknown")
                wl = wl_macs.get(mac)
                conn_type = "0" if wl is None else ("3" if wl["is_5g"] else "1")
                hosts.append({
                    "IPAddress": ip,
                    "MACAddress": mac,
                    "hostName": name,
                    "active": "1" if (ip or wl is not None) else "0",
                    "X_TP_ConnType": conn_type,
                    "leaseTimeRemaining": "0",
                })

            return empty_poll_snapshot(model_name="OpenWrt Router", hosts=hosts, stat_entries=stat_entries)

    def _get_ban_rules_unlocked(self) -> list[dict[str, Any]]:
        res = self._call_unlocked("uci", "get", {"config": "firewall", "type": "rule"})
        values = (res or {}).get("values") or {}
        out: list[dict[str, Any]] = []
        for sec_id, rule in values.items():
            if not isinstance(rule, dict):
                continue
            rname = str(rule.get("name") or "")
            if rname.startswith("wifipulse_ban_") and rule.get("src_mac"):
                try:
                    mac = normalize_mac(str(rule["src_mac"]))
                except ValueError:
                    continue
                out.append({"mac": mac, "name": rname, "section": sec_id})
        return out

    def get_banned_devices(self) -> list[dict[str, Any]]:
        with self._lock:
            try:
                return self._get_ban_rules_unlocked()
            except Exception:
                return []

    def ban_device(self, mac: str, name: str = "") -> dict[str, Any]:
        norm = normalize_mac(mac)
        rule_name = f"wifipulse_ban_{norm.replace(':', '')}"
        with self._lock:
            existing = self._get_ban_rules_unlocked()
            if any(r["mac"] == norm for r in existing):
                return {"ok": True, "already_banned": True, "mac": norm}
            self._call_unlocked(
                "uci",
                "add",
                {
                    "config": "firewall",
                    "type": "rule",
                    "values": {
                        "name": rule_name,
                        "src": "lan",
                        "dest": "wan",
                        "src_mac": norm,
                        "target": "REJECT",
                        "enabled": "1",
                    },
                },
            )
            self._call_unlocked("uci", "commit", {"config": "firewall"})
            self._call_unlocked("rc", "init", {"name": "firewall", "action": "reload"})
            return {"ok": True, "mac": norm}

    def unban_device(self, mac: str) -> dict[str, Any]:
        norm = normalize_mac(mac)
        with self._lock:
            existing = self._get_ban_rules_unlocked()
            removed = 0
            for item in existing:
                if item["mac"] == norm:
                    self._call_unlocked("uci", "delete", {"config": "firewall", "section": item["section"]})
                    removed += 1
            if removed:
                self._call_unlocked("uci", "commit", {"config": "firewall"})
                self._call_unlocked("rc", "init", {"name": "firewall", "action": "reload"})
            return {"ok": True, "mac": norm, "removed": removed}

    def set_lan_dhcp_dns(self, primary: str, secondary: str = "") -> tuple[bool, str, str | None]:
        opt = f"6,{primary}" + (f",{secondary}" if secondary else "")
        with self._lock:
            try:
                self._call_unlocked("uci", "set", {"config": "dhcp", "section": "lan", "values": {"dhcp_option": [opt]}})
                self._call_unlocked("uci", "commit", {"config": "dhcp"})
                self._call_unlocked("rc", "init", {"name": "dnsmasq", "action": "reload"})
                raw = ",".join(x for x in (primary, secondary) if x)
                return True, raw, None
            except Exception as exc:
                return False, "", str(exc)

    def logout(self) -> None:
        with self._lock:
            self._rpc_session = None
            self._session.close()
