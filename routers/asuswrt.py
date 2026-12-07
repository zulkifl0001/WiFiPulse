"""ASUS / AsusWRT & Asuswrt-Merlin HTTP API router adapter."""

from __future__ import annotations

import base64
import json
import re
import threading
from typing import Any

import requests
import urllib3

from routers.base import RouterAdapter, RouterCapabilities, empty_poll_snapshot, normalize_mac

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

_ASUS_UA = "asusrouter-Android-DUTUtil-1.0.0.245"


class AsusWrtAdapter(RouterAdapter):
    """Adapter for ASUS routers running stock AsusWRT or Asuswrt-Merlin."""

    adapter_name = "asuswrt"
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
        self.base_url = f"http://{host}"
        self._lock = threading.Lock()
        self._session = requests.Session()
        self._session.headers.update({"User-Agent": _ASUS_UA})
        self._authenticated = False

    def _login_unlocked(self) -> None:
        self._session.close()
        self._session = requests.Session()
        self._session.headers.update({"User-Agent": _ASUS_UA})
        self._authenticated = False

        token_raw = base64.b64encode(f"{self.username}:{self.password}".encode("utf-8")).decode("ascii")
        last_err: Exception | None = None
        for scheme in ("http", "https"):
            base = f"{scheme}://{self.host}"
            try:
                resp = self._session.post(
                    f"{base}/login.cgi",
                    data={"login_authorization": token_raw},
                    headers={"Referer": f"{base}/Main_Login.asp"},
                    timeout=self.timeout,
                    verify=False,
                )
                if resp.status_code == 200 and (
                    "asus_token" in self._session.cookies.get_dict()
                    or "asus_token" in resp.text
                ):
                    self.base_url = base
                    self._authenticated = True
                    return
            except Exception as exc:
                last_err = exc
        raise RuntimeError(f"AsusWRT authentication failed: {last_err or 'invalid credentials'}")

    def login(self) -> None:
        with self._lock:
            self._login_unlocked()

    def _app_get_unlocked(self, hook: str) -> dict[str, Any]:
        if not self._authenticated:
            self._login_unlocked()
        resp = self._session.post(
            f"{self.base_url}/appGet.cgi",
            data={"hook": hook},
            headers={"Referer": f"{self.base_url}/index.asp"},
            timeout=self.timeout,
            verify=False,
        )
        if resp.status_code in (401, 403) or "login.cgi" in resp.url:
            self._login_unlocked()
            resp = self._session.post(
                f"{self.base_url}/appGet.cgi",
                data={"hook": hook},
                headers={"Referer": f"{self.base_url}/index.asp"},
                timeout=self.timeout,
                verify=False,
            )
        resp.raise_for_status()
        try:
            return resp.json()
        except ValueError:
            text = resp.text.strip()
            cleaned = re.sub(r",(\s*[}\]])", r"\1", text)
            return json.loads(cleaned)

    def _apply_nvram_unlocked(self, params: dict[str, str]) -> None:
        if not self._authenticated:
            self._login_unlocked()
        payload = {"action_mode": "apply", **params}
        resp = self._session.post(
            f"{self.base_url}/applyapp.cgi",
            data=payload,
            headers={"Referer": f"{self.base_url}/index.asp"},
            timeout=self.timeout,
            verify=False,
        )
        resp.raise_for_status()

    def poll(self) -> dict[str, Any]:
        with self._lock:
            data = self._app_get_unlocked(
                "get_clientlist();uptime();nvram_get(dhcp_dns1_x);nvram_get(dhcp_dns2_x);nvram_get(firmver);nvram_get(productid)"
            )
            clients = data.get("get_clientlist") or {}
            hosts: list[dict[str, str]] = []
            for raw_mac, info in clients.items():
                if not isinstance(info, dict):
                    continue
                if raw_mac in ("maclist", "ClientAPILevel"):
                    continue
                try:
                    mac = normalize_mac(raw_mac)
                except ValueError:
                    continue
                if str(info.get("isOnline", "1")) != "1":
                    continue
                is_wl = str(info.get("isWL", "0"))
                conn_type = "0" if is_wl == "0" else ("1" if is_wl == "1" else "3")
                name = str(info.get("nickName") or info.get("name") or "Unknown").strip()
                hosts.append({
                    "IPAddress": str(info.get("ip") or ""),
                    "MACAddress": mac,
                    "hostName": name,
                    "active": "1",
                    "X_TP_ConnType": conn_type,
                    "leaseTimeRemaining": "0",
                })
            d1 = str(data.get("dhcp_dns1_x") or "").strip()
            d2 = str(data.get("dhcp_dns2_x") or "").strip()
            dns_raw = ",".join(x for x in (d1, d2) if x)
            model = str(data.get("productid") or "ASUS Router")
            fw = str(data.get("firmver") or "")
            up_str = str(data.get("uptime") or "")
            return empty_poll_snapshot(model_name=model, sw_version=fw, hosts=hosts, dhcp_dns=dns_raw, uptime=0 if not up_str.isdigit() else int(up_str))

    def _read_multifilter_unlocked(self) -> tuple[list[str], list[str], list[str]]:
        data = self._app_get_unlocked(
            "nvram_get(MULTIFILTER_ENABLE);nvram_get(MULTIFILTER_MAC);nvram_get(MULTIFILTER_DEVICENAME)"
        )
        en = [x for x in str(data.get("MULTIFILTER_ENABLE") or "").split(">") if x != ""]
        macs = [x for x in str(data.get("MULTIFILTER_MAC") or "").split(">") if x != ""]
        names = [x for x in str(data.get("MULTIFILTER_DEVICENAME") or "").split(">") if x != ""]
        n = min(len(macs), max(len(en), len(macs)))
        while len(en) < len(macs):
            en.append("1")
        while len(names) < len(macs):
            names.append("Device")
        return en[: len(macs)], macs, names[: len(macs)]

    def get_banned_devices(self) -> list[dict[str, Any]]:
        with self._lock:
            try:
                en, macs, names = self._read_multifilter_unlocked()
            except Exception:
                return []
            out: list[dict[str, Any]] = []
            for e, m, nm in zip(en, macs, names):
                if e == "0":
                    continue
                try:
                    norm = normalize_mac(m)
                except ValueError:
                    continue
                out.append({"mac": norm, "name": nm or norm})
            return out

    def ban_device(self, mac: str, name: str = "") -> dict[str, Any]:
        norm = normalize_mac(mac)
        clean_name = re.sub(r"[><\r\n]", "", (name or "Device")).strip()[:24] or "Device"
        with self._lock:
            en, macs, names = self._read_multifilter_unlocked()
            norm_list = [m.replace("-", ":").upper() for m in macs]
            if norm in norm_list:
                idx = norm_list.index(norm)
                en[idx] = "1"
            else:
                en.append("1")
                macs.append(norm)
                names.append(clean_name)
            self._apply_nvram_unlocked({
                "MULTIFILTER_ALL": "1",
                "MULTIFILTER_ENABLE": ">".join(en),
                "MULTIFILTER_MAC": ">".join(macs),
                "MULTIFILTER_DEVICENAME": ">".join(names),
                "rc_service": "restart_firewall",
            })
            return {"ok": True, "mac": norm}

    def unban_device(self, mac: str) -> dict[str, Any]:
        norm = normalize_mac(mac)
        with self._lock:
            en, macs, names = self._read_multifilter_unlocked()
            new_en, new_macs, new_names = [], [], []
            for e, m, nm in zip(en, macs, names):
                if m.replace("-", ":").upper() == norm:
                    continue
                new_en.append(e)
                new_macs.append(m)
                new_names.append(nm)
            self._apply_nvram_unlocked({
                "MULTIFILTER_ALL": "1" if new_macs else "0",
                "MULTIFILTER_ENABLE": ">".join(new_en),
                "MULTIFILTER_MAC": ">".join(new_macs),
                "MULTIFILTER_DEVICENAME": ">".join(new_names),
                "rc_service": "restart_firewall",
            })
            return {"ok": True, "mac": norm}

    def set_lan_dhcp_dns(self, primary: str, secondary: str = "") -> tuple[bool, str, str | None]:
        with self._lock:
            try:
                self._apply_nvram_unlocked({
                    "dhcp_dns1_x": primary,
                    "dhcp_dns2_x": secondary,
                    "rc_service": "restart_dnsmasq",
                })
                raw = ",".join(x for x in (primary, secondary) if x)
                return True, raw, None
            except Exception as exc:
                return False, "", str(exc)

    def logout(self) -> None:
        with self._lock:
            self._authenticated = False
            self._session.close()
