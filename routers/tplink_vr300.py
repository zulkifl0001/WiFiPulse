"""TP-Link Archer VR300 (and compatible RSA + CGI/TR-069 models) router adapter."""

from __future__ import annotations

import base64
import re
import threading
import time
from typing import Any

import requests
from Crypto.Cipher import PKCS1_v1_5
from Crypto.PublicKey import RSA

from routers.base import RouterAdapter, RouterCapabilities

_SENSITIVE_KEYS = frozenset({
    "x_tp_presharedkey",
    "presharedkey",
    "username",
    "password",
    "x_tp_radiusserverpassword",
})


class RouterError(RuntimeError):
    """Raised when the router CGI or authentication fails."""


def parse_cgi_response(text: str) -> tuple[dict[int, list[dict[str, str]]], int]:
    """Parse TP-Link CGI response into ({section_idx: [entry_dicts]}, error_code)."""
    sections: dict[int, list[dict[str, str]]] = {}
    current_entry: dict[str, str] | None = None
    error_code = 0

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("[error]"):
            try:
                error_code = int(line[7:].strip())
            except ValueError:
                error_code = -1
            continue
        m = re.match(r"^\[([^\]]+)\](\d+)$", line)
        if m:
            stack = m.group(1)
            idx = int(m.group(2))
            current_entry = {"_stack": stack}
            sections.setdefault(idx, []).append(current_entry)
            continue
        if "=" in line and current_entry is not None:
            k, v = line.split("=", 1)
            if k.strip().lower() not in _SENSITIVE_KEYS:
                current_entry[k.strip()] = v.strip()

    return sections, error_code


def _normalize_ban_mac(mac: str) -> str:
    clean = mac.replace("-", ":").upper().strip()
    if not re.match(r"^(?:[0-9A-F]{2}:){5}[0-9A-F]{2}$", clean):
        raise ValueError(f"Invalid MAC address: {mac}")
    if clean in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"):
        raise ValueError(f"Refusing to block reserved MAC: {mac}")
    return clean


def _build_blacklist_entry_name(name: str, mac: str) -> str:
    norm_mac = _normalize_ban_mac(mac)
    clean = re.sub(r"[^A-Za-z0-9_-]", "", (name or "").strip())[:16] or "Device"
    return f"{clean}#{norm_mac.replace(':', '')}_bl"


class ArcherVR300Client(RouterAdapter):
    """Thread-safe client for TP-Link Archer VR300 (RSA + CGI/TR-069 API)."""

    adapter_name = "tplink_vr300"
    capabilities = RouterCapabilities(
        per_device_bandwidth=True,
        wifi_band_info=True,
        dsl_stats=True,
        traffic_monitor_toggle=True,
        dhcp_dns_control=True,
        radio_details=True,
        access_control=True,
    )

    def __init__(self, host: str, username: str, password: str, timeout: float = 5.0) -> None:
        self.host = host
        self.base_url = f"http://{host}"
        self.username = username
        self.password = password
        self.timeout = timeout
        self._lock = threading.Lock()
        self._session = requests.Session()
        self._session.headers.update({"Referer": f"{self.base_url}/"})
        self._authenticated = False

    @property
    def is_authenticated(self) -> bool:
        return self._authenticated

    def _rsa_encrypt(self, text: str, nn_hex: str, ee_hex: str) -> str:
        key = RSA.construct((int(nn_hex, 16), int(ee_hex, 16)))
        cipher = PKCS1_v1_5.new(key)
        return cipher.encrypt(text.encode("utf-8")).hex().zfill(256)

    def login(self) -> None:
        """Authenticate with the router and capture JSESSIONID + TokenID."""
        with self._lock:
            self._login_unlocked()

    def _login_unlocked(self) -> None:
        self._session.close()
        self._session = requests.Session()
        self._session.headers.update({"Referer": f"{self.base_url}/"})
        self._authenticated = False

        parm = self._session.post(f"{self.base_url}/cgi/getParm", timeout=self.timeout)
        parm.raise_for_status()
        nn_m = re.search(r'var nn="([0-9A-Fa-f]+)"', parm.text)
        ee_m = re.search(r'var ee="([0-9A-Fa-f]+)"', parm.text)
        if not nn_m or not ee_m:
            raise RouterError("Failed to parse RSA parameters from /cgi/getParm")

        user_enc = self._rsa_encrypt(self.username, nn_m.group(1), ee_m.group(1))
        pass_b64 = base64.b64encode(self.password.encode("utf-8")).decode("ascii")
        pass_enc = self._rsa_encrypt(pass_b64, nn_m.group(1), ee_m.group(1))

        login_url = (
            f"{self.base_url}/cgi/login"
            f"?UserName={user_enc}&Passwd={pass_enc}&Action=1&LoginStatus=0"
        )
        res = self._session.post(login_url, timeout=self.timeout)
        res.raise_for_status()
        if "JSESSIONID" not in self._session.cookies.get_dict():
            raise RouterError(f"Router login failed: {res.text[:200]}")

        home = self._session.get(f"{self.base_url}/", timeout=self.timeout)
        home.raise_for_status()
        tok_m = re.search(r'var token="([^"]+)"', home.text)
        if tok_m:
            self._session.headers["TokenID"] = tok_m.group(1)
        self._authenticated = True

    def logout(self) -> None:
        """Cleanly log out of the router web session."""
        with self._lock:
            if not self._authenticated:
                return
            try:
                self._session.post(
                    f"{self.base_url}/cgi?8",
                    data="[/cgi/logout#0,0,0,0,0,0#0,0,0,0,0,0]0,0\r\n",
                    timeout=self.timeout,
                )
            except requests.RequestException:
                pass
            finally:
                self._authenticated = False
                self._session.headers.pop("TokenID", None)

    def _cgi_post_unlocked(self, query: str, payload: str) -> tuple[dict[int, list[dict[str, str]]], int]:
        if not self._authenticated:
            self._login_unlocked()

        url = f"{self.base_url}/cgi?{query}"
        try:
            resp = self._session.post(url, data=payload, timeout=self.timeout)
            needs_relogin = resp.status_code >= 400 or "login" in resp.text[:300].lower()
        except requests.RequestException:
            needs_relogin = True

        if needs_relogin:
            self._login_unlocked()
            resp = self._session.post(url, data=payload, timeout=self.timeout)

        resp.raise_for_status()
        sections, err = parse_cgi_response(resp.text)
        return sections, err

    def set_traffic_monitor(self, enabled: bool) -> bool:
        """Enable or disable the router's built-in Traffic Monitor (STAT_CFG)."""
        val = "1" if enabled else "0"
        payload = f"[STAT_CFG#0,0,0,0,0,0#0,0,0,0,0,0]0,1\r\nEnable={val}\r\n"
        with self._lock:
            _, err = self._cgi_post_unlocked("2", payload)
            return err == 0

    def set_lan_dhcp_dns(self, primary: str, secondary: str = "") -> tuple[bool, str, str | None]:
        """Update DHCP DNSServers on LAN_HOST_CFG (e.g. '192.168.1.10,192.168.1.1')."""
        candidates = (
            [f"{primary},{secondary}"]
            if secondary
            else [f"{primary},0.0.0.0", f"{primary},", primary]
        )
        last_err: str | None = None
        actual = ""
        with self._lock:
            for dns_str in candidates:
                payload = f"[LAN_HOST_CFG#1,0,0,0,0,0#0,0,0,0,0,0]0,1\r\nDNSServers={dns_str}\r\n"
                try:
                    _, err = self._cgi_post_unlocked("2", payload)
                    if err != 0:
                        last_err = f"Router returned CGI error {err} for DNSServers={dns_str}"
                        continue
                    s, e2 = self._cgi_post_unlocked("1", "[LAN_HOST_CFG#1,0,0,0,0,0#0,0,0,0,0,0]0,0\r\n")
                    if e2 != 0:
                        last_err = f"Router readback returned CGI error {e2}"
                        continue
                    actual = ((s.get(0) or [{}])[0]).get("DNSServers", "")
                    parts = [p.strip() for p in actual.split(",") if p.strip()]
                    if not parts or parts[0] != primary:
                        last_err = f"Router stored '{actual}' instead of primary '{primary}'"
                        continue
                    if secondary and secondary not in parts:
                        last_err = f"Router stored '{actual}' without secondary '{secondary}'"
                        continue
                    if not secondary and any(p in ("8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1") for p in parts[1:]):
                        last_err = f"Router retained public DNS in '{actual}'"
                        continue
                    return True, actual, None
                except Exception as exc:
                    last_err = str(exc)
                    continue
        return False, actual, last_err

    def ensure_dhcp_reservation(self, mac: str, ip: str) -> bool:
        """Ensure a static DHCP IP reservation exists for (mac, ip) on the Archer VR300."""
        clean_mac = mac.replace("-", ":").upper().strip()
        if not clean_mac or not ip:
            return False
        with self._lock:
            s, err = self._cgi_post_unlocked("5", "[LAN_DHCP_STATIC_ADDR#0,0,0,0,0,0#0,0,0,0,0,0]0,0\r\n")
            if err == 0:
                for row in s.get(0, []):
                    if (row.get("chaddr") or "").upper() == clean_mac and row.get("yiaddr") == ip:
                        return True
            add_payload = (
                "[LAN_DHCP_STATIC_ADDR#0,0,0,0,0,0#1,0,0,0,0,0]0,3\r\n"
                "enable=1\r\n"
                f"chaddr={clean_mac}\r\n"
                f"yiaddr={ip}\r\n"
            )
            _, add_err = self._cgi_post_unlocked("3", add_payload)
            return add_err == 0

    def poll(self) -> dict[str, Any]:
        """Refresh wireless counters and fetch all host, radio, DSL, and traffic stats."""
        with self._lock:
            refresh_payload = (
                "[ACT_WLAN_UPDATE_ASSOC#1,1,0,0,0,0#0,0,0,0,0,0]0,0\r\n"
                "[ACT_WLAN_UPDATE_ASSOC#1,2,0,0,0,0#0,0,0,0,0,0]1,0\r\n"
            )
            self._cgi_post_unlocked("7&7", refresh_payload)

            main_payload = (
                "[LAN_HOST_ENTRY#0,0,0,0,0,0#0,0,0,0,0,0]0,0\r\n"
                "[LAN_WLAN_ASSOC_DEV#0,0,0,0,0,0#0,0,0,0,0,0]1,0\r\n"
                "[LAN_WLAN#0,0,0,0,0,0#0,0,0,0,0,0]2,0\r\n"
                "[STAT_CFG#0,0,0,0,0,0#0,0,0,0,0,0]3,0\r\n"
                "[WAN_DSL_INTF_CFG#0,0,0,0,0,0#0,0,0,0,0,0]4,0\r\n"
                "[WAN_PPP_CONN#0,0,0,0,0,0#0,0,0,0,0,0]5,0\r\n"
                "[WAN_DSL_INTF_STATS_TOTAL#1,0,0,0,0,0#0,0,0,0,0,0]6,0\r\n"
                "[IGD_DEV_INFO#0,0,0,0,0,0#0,0,0,0,0,0]7,0\r\n"
                "[LAN_HOST_CFG#1,0,0,0,0,0#0,0,0,0,0,0]8,0\r\n"
            )
            sections, err = self._cgi_post_unlocked("5&5&5&1&5&5&1&1&1", main_payload)
            if err not in (0,):
                raise RouterError(f"Main CGI poll returned error {err}")

            stat_cfg = (sections.get(3) or [{}])[0]
            traffic_enabled = stat_cfg.get("enable") == "1"

            if_sts: list[dict[str, str]] = []
            stat_entries: list[dict[str, str]] = []
            if traffic_enabled:
                try:
                    s_if, e_if = self._cgi_post_unlocked(
                        "5", "[IF_STS_ENTRY#0,0,0,0,0,0#0,0,0,0,0,0]0,0\r\n"
                    )
                    if e_if == 0:
                        if_sts = s_if.get(0, [])
                except Exception:
                    pass
                try:
                    s_st, e_st = self._cgi_post_unlocked(
                        "5", "[STAT_ENTRY#0,0,0,0,0,0#0,0,0,0,0,0]0,0\r\n"
                    )
                    if e_st == 0:
                        stat_entries = s_st.get(0, [])
                except Exception:
                    pass

            return {
                "timestamp": time.time(),
                "hosts": sections.get(0, []),
                "assoc_devs": sections.get(1, []),
                "wlans": sections.get(2, []),
                "stat_cfg": stat_cfg,
                "traffic_monitor_enabled": traffic_enabled,
                "dsl_cfg": sections.get(4, []),
                "wan_ppp": sections.get(5, []),
                "dsl_stats": (sections.get(6) or [{}])[0],
                "device_info": (sections.get(7) or [{}])[0],
                "dhcp_cfg": (sections.get(8) or [{}])[0],
                "if_sts": if_sts,
                "stat_entries": stat_entries,
            }

    def _get_banned_devices_unlocked(self) -> list[dict[str, Any]]:
        if not self._authenticated:
            self._login_unlocked()
        payload = (
            "[INTERNAL_HOST#0,0,0,0,0,0#0,0,0,0,0,0]0,0\r\n"
            "[RULE#0,0,0,0,0,0#0,0,0,0,0,0]1,0\r\n"
        )
        sections, err = self._cgi_post_unlocked("5&5", payload)
        if err != 0:
            return []
        hosts_by_name: dict[str, dict[str, str]] = {}
        for h in sections.get(0, []):
            ename = h.get("entryName", "")
            if ename:
                hosts_by_name[ename] = h

        banned: list[dict[str, Any]] = []
        for r in sections.get(1, []):
            if r.get("isParentCtrl") == "0" and r.get("action") == "1":
                ref = r.get("internalHostRef", "")
                h = hosts_by_name.get(ref)
                if not h:
                    continue
                mac = (h.get("mac") or "").replace("-", ":").upper().strip()
                if not mac:
                    continue
                display = ref.rsplit("#", 1)[0] if "#" in ref else ref
                banned.append({
                    "mac": mac,
                    "name": display or mac,
                    "entry_name": ref,
                    "host_stack": h.get("_stack", ""),
                    "rule_stack": r.get("_stack", ""),
                })
        return banned

    def get_banned_devices(self) -> list[dict[str, Any]]:
        with self._lock:
            try:
                return self._get_banned_devices_unlocked()
            except Exception:
                return []

    def ban_device(self, mac: str, name: str = "") -> dict[str, Any]:
        norm_mac = _normalize_ban_mac(mac)
        entry_name = _build_blacklist_entry_name(name, norm_mac)
        with self._lock:
            if not self._authenticated:
                self._login_unlocked()
            existing = self._get_banned_devices_unlocked()
            already = any(b["mac"] == norm_mac for b in existing)

            if not already:
                add_payload = (
                    "[INTERNAL_HOST#0,0,0,0,0,0#0,0,0,0,0,0]0,4\r\n"
                    "type=1\r\n"
                    f"entryName={entry_name}\r\n"
                    f"mac={norm_mac}\r\n"
                    "isParentCtrl=0\r\n"
                    "[RULE#0,0,0,0,0,0#0,0,0,0,0,0]1,7\r\n"
                    "isParentCtrl=0\r\n"
                    f"ruleName={entry_name}\r\n"
                    f"internalHostRef={entry_name}\r\n"
                    "externalHostRef=\r\n"
                    "scheduleRef=\r\n"
                    "action=1\r\n"
                    "enable=1\r\n"
                )
                _, add_err = self._cgi_post_unlocked("3&3", add_payload)
                if add_err != 0:
                    return {"ok": False, "error": f"Router blacklist add failed (err {add_err})"}

            # Enforce Blacklist mode (firewallMode=1) and enable Access Control (IPv4 + IPv6)
            fw_payload = (
                "[FIREWALL#0,0,0,0,0,0#0,0,0,0,0,0]0,2\r\n"
                "firewallMode=1\r\n"
                "enable=1\r\n"
                "[IP6_FIREWALL#0,0,0,0,0,0#0,0,0,0,0,0]1,1\r\n"
                "enable=1\r\n"
            )
            _, fw_err = self._cgi_post_unlocked("2&2", fw_payload)
            if fw_err != 0:
                _, fw_err = self._cgi_post_unlocked(
                    "2",
                    "[FIREWALL#0,0,0,0,0,0#0,0,0,0,0,0]0,2\r\nfirewallMode=1\r\nenable=1\r\n",
                )
                if fw_err != 0:
                    return {"ok": False, "error": f"Router FIREWALL update failed (err {fw_err})"}

            if already:
                return {"ok": True, "already_banned": True, "mac": norm_mac}
            return {"ok": True, "mac": norm_mac, "entry_name": entry_name}

    def unban_device(self, mac: str) -> dict[str, Any]:
        norm_mac = _normalize_ban_mac(mac)
        with self._lock:
            if not self._authenticated:
                self._login_unlocked()
            existing = self._get_banned_devices_unlocked()
            matches = [b for b in existing if b["mac"] == norm_mac]
            removed = 0
            for item in matches:
                rstk = item.get("rule_stack")
                hstk = item.get("host_stack")
                if rstk and hstk:
                    del_payload = (
                        f"[RULE#{rstk}#0,0,0,0,0,0]0,0\r\n"
                        f"[INTERNAL_HOST#{hstk}#0,0,0,0,0,0]1,0\r\n"
                    )
                    _, derr = self._cgi_post_unlocked("4&4", del_payload)
                    if derr == 0:
                        removed += 1
            remaining = [b for b in existing if b["mac"] != norm_mac]
            if not remaining:
                _, fw_err = self._cgi_post_unlocked(
                    "2&2",
                    "[FIREWALL#0,0,0,0,0,0#0,0,0,0,0,0]0,1\r\nenable=0\r\n"
                    "[IP6_FIREWALL#0,0,0,0,0,0#0,0,0,0,0,0]1,1\r\nenable=0\r\n",
                )
                if fw_err != 0:
                    self._cgi_post_unlocked(
                        "2",
                        "[FIREWALL#0,0,0,0,0,0#0,0,0,0,0,0]0,1\r\nenable=0\r\n",
                    )
            return {"ok": True, "mac": norm_mac, "removed": removed}

    def ban_devices_batch(self, items: list[tuple[str, str]]) -> dict[str, Any]:
        banned: list[str] = []
        errors: list[str] = []
        with self._lock:
            if not self._authenticated:
                self._login_unlocked()
            existing = self._get_banned_devices_unlocked()
            existing_macs = {b["mac"] for b in existing}
            for mac, name in items:
                try:
                    norm_mac = _normalize_ban_mac(mac)
                except ValueError as exc:
                    errors.append(str(exc))
                    continue
                if norm_mac in existing_macs:
                    banned.append(norm_mac)
                    continue
                entry_name = _build_blacklist_entry_name(name, norm_mac)
                add_payload = (
                    "[INTERNAL_HOST#0,0,0,0,0,0#0,0,0,0,0,0]0,4\r\n"
                    "type=1\r\n"
                    f"entryName={entry_name}\r\n"
                    f"mac={norm_mac}\r\n"
                    "isParentCtrl=0\r\n"
                    "[RULE#0,0,0,0,0,0#0,0,0,0,0,0]1,7\r\n"
                    "isParentCtrl=0\r\n"
                    f"ruleName={entry_name}\r\n"
                    f"internalHostRef={entry_name}\r\n"
                    "externalHostRef=\r\n"
                    "scheduleRef=\r\n"
                    "action=1\r\n"
                    "enable=1\r\n"
                )
                try:
                    _, add_err = self._cgi_post_unlocked("3&3", add_payload)
                except Exception as exc:
                    errors.append(f"{norm_mac}: {exc}")
                    continue
                if add_err != 0:
                    errors.append(f"{norm_mac}: CGI err {add_err}")
                    continue
                existing_macs.add(norm_mac)
                banned.append(norm_mac)

            if banned:
                fw_payload = (
                    "[FIREWALL#0,0,0,0,0,0#0,0,0,0,0,0]0,2\r\n"
                    "firewallMode=1\r\n"
                    "enable=1\r\n"
                    "[IP6_FIREWALL#0,0,0,0,0,0#0,0,0,0,0,0]1,1\r\n"
                    "enable=1\r\n"
                )
                _, fw_err = self._cgi_post_unlocked("2&2", fw_payload)
                if fw_err != 0:
                    _, fw_err = self._cgi_post_unlocked(
                        "2",
                        "[FIREWALL#0,0,0,0,0,0#0,0,0,0,0,0]0,2\r\nfirewallMode=1\r\nenable=1\r\n",
                    )
                    if fw_err != 0:
                        return {"ok": False, "banned": [], "errors": [f"Router FIREWALL update failed (err {fw_err})"]}
        return {"ok": len(banned) > 0, "banned": banned, "errors": errors}

    def unban_devices_batch(self, macs: list[str]) -> dict[str, Any]:
        target_set: set[str] = set()
        errors: list[str] = []
        for mac in macs:
            try:
                target_set.add(_normalize_ban_mac(mac))
            except ValueError as exc:
                errors.append(str(exc))
        unbanned: list[str] = []
        with self._lock:
            if not self._authenticated:
                self._login_unlocked()
            existing = self._get_banned_devices_unlocked()
            remaining: list[dict[str, Any]] = []
            for item in existing:
                if item["mac"] in target_set:
                    rstk = item.get("rule_stack")
                    hstk = item.get("host_stack")
                    if rstk and hstk:
                        del_payload = (
                            f"[RULE#{rstk}#0,0,0,0,0,0]0,0\r\n"
                            f"[INTERNAL_HOST#{hstk}#0,0,0,0,0,0]1,0\r\n"
                        )
                        try:
                            _, derr = self._cgi_post_unlocked("4&4", del_payload)
                        except Exception as exc:
                            errors.append(f"{item['mac']}: {exc}")
                            remaining.append(item)
                            continue
                        if derr == 0:
                            unbanned.append(item["mac"])
                        else:
                            errors.append(f"{item['mac']}: CGI del err {derr}")
                            remaining.append(item)
                else:
                    remaining.append(item)
            if not remaining:
                _, fw_err = self._cgi_post_unlocked(
                    "2&2",
                    "[FIREWALL#0,0,0,0,0,0#0,0,0,0,0,0]0,1\r\nenable=0\r\n"
                    "[IP6_FIREWALL#0,0,0,0,0,0#0,0,0,0,0,0]1,1\r\nenable=0\r\n",
                )
                if fw_err != 0:
                    self._cgi_post_unlocked(
                        "2",
                        "[FIREWALL#0,0,0,0,0,0#0,0,0,0,0,0]0,1\r\nenable=0\r\n",
                    )
        return {"ok": len(errors) == 0, "unbanned": unbanned, "errors": errors}
