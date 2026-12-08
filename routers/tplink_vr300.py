"""TP-Link Archer VR300 (and compatible RSA + CGI/TR-069 models) router adapter."""

from __future__ import annotations

import base64
import ipaddress
import re
import struct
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


def _ip_to_signed32(ip: str) -> int:
    """Convert dotted IPv4 string to TP-Link's signed 32-bit big-endian integer."""
    addr = ipaddress.IPv4Address((ip or "").strip())
    return struct.unpack("!i", addr.packed)[0]


def _int_to_ip(raw: Any) -> str:
    """Convert TP-Link signed/unsigned 32-bit integer string back to dotted IPv4."""
    try:
        val = int(str(raw).strip())
    except (TypeError, ValueError):
        return ""
    if val == 0:
        return ""
    return str(ipaddress.IPv4Address(val & 0xFFFFFFFF))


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
        bandwidth_control=True,
        guest_wifi=True,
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

    def _ensure_dhcp_reservation_unlocked(self, mac: str, ip: str) -> bool:
        """Ensure a static DHCP IP reservation exists (caller must hold self._lock)."""
        clean_mac = mac.replace("-", ":").upper().strip()
        if not clean_mac or not ip:
            return False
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

    def ensure_dhcp_reservation(self, mac: str, ip: str) -> bool:
        """Ensure a static DHCP IP reservation exists for (mac, ip) on the Archer VR300."""
        clean_mac = mac.replace("-", ":").upper().strip()
        if not clean_mac or not ip:
            return False
        with self._lock:
            return self._ensure_dhcp_reservation_unlocked(clean_mac, ip)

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

    def bounce_wifi_radios(self) -> dict[str, Any]:
        """Restart udhcpd (1h lease) and reload active WLAN radios (never disables enable=1)."""
        with self._lock:
            if not self._authenticated:
                self._login_unlocked()
            try:
                self._cgi_post_unlocked(
                    "2",
                    "[LAN_HOST_CFG#1,0,0,0,0,0#0,0,0,0,0,0]0,1\r\nDHCPServerEnable=0\r\n",
                )
                time.sleep(1.0)
            except Exception:
                pass
            finally:
                try:
                    self._cgi_post_unlocked(
                        "2",
                        "[LAN_HOST_CFG#1,0,0,0,0,0#0,0,0,0,0,0]0,2\r\n"
                        "DHCPServerEnable=1\r\n"
                        "DHCPLeaseTime=3600\r\n",
                    )
                except Exception:
                    pass

            s, err = self._cgi_post_unlocked("5", "[LAN_WLAN#0,0,0,0,0,0#0,0,0,0,0,0]0,0\r\n")
            if err != 0:
                return {"ok": False, "error": f"Failed to read WLAN radios (err {err})"}

            enabled = [w for w in s.get(0, []) if w.get("enable") == "1" and w.get("_stack")]
            if not enabled:
                return {"ok": False, "error": "No enabled WLAN radios found"}

            op = "&".join(["2"] * len(enabled))
            blocks: list[str] = []
            for idx, w in enumerate(enabled):
                stk = w["_stack"]
                cur_bi = str(w.get("X_TP_BeaconInterval") or "100").strip()
                next_bi = "101" if cur_bi == "100" else "100"
                blocks.append(
                    f"[LAN_WLAN#{stk}#0,0,0,0,0,0]{idx},2\r\n"
                    "enable=1\r\n"
                    f"X_TP_BeaconInterval={next_bi}\r\n"
                )
            payload = "".join(blocks)
            try:
                _, set_err = self._cgi_post_unlocked(op, payload)
                if set_err != 0:
                    return {"ok": False, "error": f"WLAN radio reload failed (err {set_err})"}
            except requests.RequestException:
                return {"ok": True, "reloading": True, "radios": len(enabled), "lease_sec": 3600}
            return {"ok": True, "radios": len(enabled), "lease_sec": 3600}

    def _get_bandwidth_control_unlocked(self) -> dict[str, Any]:
        if not self._authenticated:
            self._login_unlocked()
        payload = (
            "[TC#0,0,0,0,0,0#0,0,0,0,0,0]0,0\r\n"
            "[TC_RULE#0,0,0,0,0,0#0,0,0,0,0,0]1,0\r\n"
            "[WAN_DSL_INTF_CFG#0,0,0,0,0,0#0,0,0,0,0,0]2,0\r\n"
        )
        sections, err = self._cgi_post_unlocked("1&5&5", payload)
        if err != 0:
            return {
                "supported": True,
                "enabled": False,
                "enable_mask": 0,
                "up_total_kbps": 0,
                "down_total_kbps": 0,
                "link_type": 1,
                "dsl_up": False,
                "dsl_up_kbps": 0,
                "dsl_down_kbps": 0,
                "rules": [],
                "error": f"Router TC read returned CGI error {err}",
            }
        tc = (sections.get(0) or [{}])[0]
        try:
            enable_mask = int(tc.get("enable") or 0)
        except ValueError:
            enable_mask = 0
        try:
            up_total = int(tc.get("upTotalBW") or 0)
        except ValueError:
            up_total = 0
        try:
            down_total = int(tc.get("downTotalBW") or 0)
        except ValueError:
            down_total = 0
        try:
            link_type = int(tc.get("linkType") or 1)
        except ValueError:
            link_type = 1

        dsl_up_row = next((d for d in sections.get(2, []) if d.get("status") == "Up"), {})
        dsl_up = bool(dsl_up_row)
        try:
            dsl_up_kbps = int(dsl_up_row.get("upstreamCurrRate") or 0)
        except ValueError:
            dsl_up_kbps = 0
        try:
            dsl_down_kbps = int(dsl_up_row.get("downstreamCurrRate") or 0)
        except ValueError:
            dsl_down_kbps = 0

        rules: list[dict[str, Any]] = []
        for r in sections.get(1, []):
            if str(r.get("ruleType") or "0") != "0":
                continue
            rules.append({
                "stack": r.get("_stack", ""),
                "start_ip": _int_to_ip(r.get("startIP")),
                "end_ip": _int_to_ip(r.get("endIP")),
                "precedence": int(r.get("precedence") or 5),
                "up_min_kbps": int(r.get("upMinBW") or 0),
                "up_max_kbps": int(r.get("upMaxBW") or 0),
                "down_min_kbps": int(r.get("downMinBW") or 0),
                "down_max_kbps": int(r.get("downMaxBW") or 0),
                "enable": str(r.get("enable") or "0") == "1",
            })
        return {
            "supported": True,
            "enabled": enable_mask != 0,
            "enable_mask": enable_mask,
            "up_total_kbps": up_total,
            "down_total_kbps": down_total,
            "link_type": link_type,
            "dsl_up": dsl_up,
            "dsl_up_kbps": dsl_up_kbps,
            "dsl_down_kbps": dsl_down_kbps,
            "rules": rules,
        }

    def get_bandwidth_control(self) -> dict[str, Any]:
        with self._lock:
            try:
                return self._get_bandwidth_control_unlocked()
            except Exception as exc:
                return {"supported": True, "enabled": False, "up_total_kbps": 0, "down_total_kbps": 0, "rules": [], "error": str(exc)}

    def set_device_bandwidth_cap(
        self,
        ip: str,
        down_max_kbps: int,
        up_max_kbps: int,
        *,
        mac: str = "",
        precedence: int = 5,
    ) -> dict[str, Any]:
        clean_ip = (ip or "").strip()
        try:
            ip_num = _ip_to_signed32(clean_ip)
        except ValueError:
            return {"ok": False, "error": f"Invalid device IPv4 address: {ip}"}

        prec = max(1, min(8, int(precedence)))
        with self._lock:
            if not self._authenticated:
                self._login_unlocked()
            if mac:
                try:
                    self._ensure_dhcp_reservation_unlocked(mac, clean_ip)
                except Exception:
                    pass

            cur = self._get_bandwidth_control_unlocked()
            if cur.get("error"):
                return {"ok": False, "error": cur["error"]}

            up_total = int(cur.get("up_total_kbps") or 0) or (int(cur.get("dsl_up_kbps") or 0) or 15000)
            down_total = int(cur.get("down_total_kbps") or 0) or (int(cur.get("dsl_down_kbps") or 0) or 72000)
            if cur.get("dsl_up"):
                if int(cur.get("dsl_up_kbps") or 0) > 0:
                    up_total = min(up_total, int(cur["dsl_up_kbps"]))
                if int(cur.get("dsl_down_kbps") or 0) > 0:
                    down_total = min(down_total, int(cur["dsl_down_kbps"]))
            up_total = max(128, up_total)
            down_total = max(256, down_total)

            down_cap = down_total if int(down_max_kbps) <= 0 else max(128, min(int(down_max_kbps), down_total))
            up_cap = up_total if int(up_max_kbps) <= 0 else max(64, min(int(up_max_kbps), up_total))
            down_min = max(1, min(128, down_cap))
            up_min = max(1, min(64, up_cap))
            link_type = 1 if cur.get("dsl_up") else int(cur.get("link_type") or 1)

            if (
                int(cur.get("enable_mask") or 0) != 3
                or int(cur.get("up_total_kbps") or 0) != up_total
                or int(cur.get("down_total_kbps") or 0) != down_total
            ):
                tc_payload = (
                    "[TC#0,0,0,0,0,0#0,0,0,0,0,0]0,4\r\n"
                    "enable=3\r\n"
                    f"linkType={link_type}\r\n"
                    f"upTotalBW={up_total}\r\n"
                    f"downTotalBW={down_total}\r\n"
                )
                _, tc_err = self._cgi_post_unlocked("2", tc_payload)
                if tc_err != 0:
                    return {"ok": False, "error": f"Router TC enable failed (CGI err {tc_err})"}

            existing_rule = next(
                (r for r in cur.get("rules", []) if r.get("start_ip") == clean_ip and r.get("end_ip") == clean_ip and r.get("stack")),
                None,
            )
            rule_fields = (
                f"startIP={ip_num}\r\n"
                f"endIP={ip_num}\r\n"
                "startPort=0\r\n"
                "endPort=0\r\n"
                "protocol=0\r\n"
                f"precedence={prec}\r\n"
                f"upMinBW={up_min}\r\n"
                f"upMaxBW={up_cap}\r\n"
                f"downMinBW={down_min}\r\n"
                f"downMaxBW={down_cap}\r\n"
                "enable=1\r\n"
                "flag=1\r\n"
            )
            if existing_rule:
                stk = existing_rule["stack"]
                rule_payload = f"[TC_RULE#{stk}#0,0,0,0,0,0]0,12\r\n{rule_fields}"
                _, r_err = self._cgi_post_unlocked("2", rule_payload)
            else:
                rule_payload = f"[TC_RULE#0,0,0,0,0,0#0,0,0,0,0,0]0,12\r\n{rule_fields}"
                _, r_err = self._cgi_post_unlocked("3", rule_payload)

            if r_err != 0:
                return {"ok": False, "error": f"Router TC_RULE save failed (CGI err {r_err})"}

            return {
                "ok": True,
                "ip": clean_ip,
                "down_kbps": down_cap,
                "up_kbps": up_cap,
                "precedence": prec,
                "down_total_kbps": down_total,
                "up_total_kbps": up_total,
            }

    def remove_device_bandwidth_cap(self, ip: str) -> dict[str, Any]:
        clean_ip = (ip or "").strip()
        with self._lock:
            if not self._authenticated:
                self._login_unlocked()
            cur = self._get_bandwidth_control_unlocked()
            if cur.get("error"):
                return {"ok": False, "error": cur["error"]}
            rules = cur.get("rules", [])
            matches = [r for r in rules if r.get("start_ip") == clean_ip and r.get("end_ip") == clean_ip and r.get("stack")]
            removed = 0
            for r in matches:
                stk = r["stack"]
                _, derr = self._cgi_post_unlocked("4", f"[TC_RULE#{stk}#0,0,0,0,0,0]0,0\r\n")
                if derr == 0:
                    removed += 1
            remaining = [r for r in rules if not (r.get("start_ip") == clean_ip and r.get("end_ip") == clean_ip)]
            if not remaining and int(cur.get("enable_mask") or 0) != 0:
                self._cgi_post_unlocked("2", "[TC#0,0,0,0,0,0#0,0,0,0,0,0]0,1\r\nenable=0\r\n")
            return {"ok": True, "ip": clean_ip, "removed": removed}

    def _get_guest_wifi_unlocked(self) -> dict[str, Any]:
        if not self._authenticated:
            self._login_unlocked()
        payload = (
            "[LAN_WLAN#0,0,0,0,0,0#0,0,0,0,0,0]0,0\r\n"
            "[LAN_WLAN_GUESTNET#0,0,0,0,0,0#0,0,0,0,0,0]1,0\r\n"
            "[LAN_WLAN_MSSIDENTRY#0,0,0,0,0,0#0,0,0,0,0,0]2,0\r\n"
        )
        sections, err = self._cgi_post_unlocked("5&5&5", payload)
        if err != 0:
            return {"supported": True, "enabled": False, "error": f"Router Guest Wi-Fi read returned CGI error {err}"}

        wlans = sections.get(0, [])
        guests = sections.get(1, [])
        vaps = sections.get(2, [])

        band_by_prefix: dict[str, str] = {}
        for w in wlans:
            stk = str(w.get("_stack") or "")
            parts = stk.split(",")
            if len(parts) >= 2:
                band_by_prefix[f"{parts[0]},{parts[1]}"] = str(w.get("X_TP_Band") or "")

        vaps_by_name = {str(v.get("name") or ""): v for v in vaps if v.get("name")}
        bands: list[dict[str, Any]] = []
        for g in guests:
            g_name = str(g.get("name") or "")
            g_stk = str(g.get("_stack") or "")
            parts = g_stk.split(",")
            band_label = band_by_prefix.get(f"{parts[0]},{parts[1]}" if len(parts) >= 2 else "", "")
            vap = vaps_by_name.get(g_name, {})
            if not g_stk or not vap.get("_stack"):
                continue
            bands.append({
                "band": band_label or ("5GHz" if "6" in g_name else "2.4GHz"),
                "name": g_name,
                "guest_stack": g_stk,
                "vap_stack": str(vap.get("_stack") or ""),
                "guest_enable": str(g.get("enable") or "0") == "1",
                "vap_enable": str(vap.get("enable") or "0") == "1",
                "ssid": str(vap.get("SSID") or ""),
                "beacon_type": str(vap.get("beaconType") or "Basic"),
                "isolate_clients": str(vap.get("isolateClients") or "0") == "1",
                "allow_lan": str(g.get("LANAccessEnable") or "0") == "1",
                "tc_enable": str(g.get("TCEnable") or "0") == "1",
                "down_kbps": int(g.get("TCMaxDownBW") or 0),
                "up_kbps": int(g.get("TCMaxUpBW") or 0),
            })

        bands.sort(key=lambda b: 0 if "2.4" in b["band"] else 1)
        primary = bands[0] if bands else {}
        sec = bands[1] if len(bands) > 1 else {}
        enabled = any(b["guest_enable"] and b["vap_enable"] for b in bands)
        return {
            "supported": True,
            "enabled": enabled,
            "ssid": primary.get("ssid", "TP-Link_Guest"),
            "ssid_5g": sec.get("ssid", ""),
            "has_password": primary.get("beacon_type", "Basic") != "Basic",
            "isolate_clients": primary.get("isolate_clients", True),
            "allow_lan": primary.get("allow_lan", False),
            "tc_enabled": primary.get("tc_enable", False),
            "down_kbps": primary.get("down_kbps", 0),
            "up_kbps": primary.get("up_kbps", 0),
            "bands": bands,
        }

    def get_guest_wifi(self) -> dict[str, Any]:
        with self._lock:
            try:
                return self._get_guest_wifi_unlocked()
            except Exception as exc:
                return {"supported": True, "enabled": False, "error": str(exc)}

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
        clean_ssid = (ssid or "").strip()
        clean_pw = password or ""
        if enabled:
            if clean_ssid and len(clean_ssid) > 32:
                return {"ok": False, "error": "Guest SSID must be 32 characters or fewer"}
            if clean_pw and (len(clean_pw) < 8 or len(clean_pw) > 63):
                return {"ok": False, "error": "Guest Wi-Fi password must be 8–63 characters (or leave blank for open Wi-Fi)"}

        with self._lock:
            if not self._authenticated:
                self._login_unlocked()
            cur = self._get_guest_wifi_unlocked()
            if cur.get("error"):
                return {"ok": False, "error": cur["error"]}
            bands = cur.get("bands") or []
            if not bands:
                return {"ok": False, "error": "No Guest Wi-Fi radio interfaces found on router"}

            if not enabled:
                for b in bands:
                    p = (
                        f"[LAN_WLAN_MSSIDENTRY#{b['vap_stack']}#0,0,0,0,0,0]0,1\r\nenable=0\r\n"
                        f"[LAN_WLAN_GUESTNET#{b['guest_stack']}#0,0,0,0,0,0]1,1\r\nenable=0\r\n"
                    )
                    _, err = self._cgi_post_unlocked("2&2", p)
                    if err != 0:
                        return {"ok": False, "error": f"Failed to disable Guest Wi-Fi (CGI err {err})"}
                return {"ok": True, "guest_wifi": self._get_guest_wifi_unlocked()}

            base_ssid = clean_ssid or cur.get("ssid") or "TP-Link_Guest"
            iso_val = "1" if isolate_clients else "0"
            lan_val = "1" if allow_lan else "0"
            d_cap = max(0, int(down_kbps))
            u_cap = max(0, int(up_kbps))
            tc_on = "1" if (d_cap > 0 or u_cap > 0) else "0"
            eff_d = d_cap if d_cap > 0 else 200
            eff_u = u_cap if u_cap > 0 else 200
            eff_d_min = max(1, min(128, eff_d))
            eff_u_min = max(1, min(64, eff_u))

            for idx, b in enumerate(bands):
                band_ssid = base_ssid if idx == 0 else (f"{base_ssid[:29]}_5G" if not base_ssid.endswith("_5G") else base_ssid)
                if clean_pw:
                    vap_lines = [
                        "enable=1",
                        f"SSID={band_ssid}",
                        "SSIDAdvertisementEnable=1",
                        f"isolateClients={iso_val}",
                        "beaconType=11i",
                        "IEEE11iAuthenticationMode=PSKAuthentication",
                        "IEEE11iEncryptionModes=AESEncryption",
                        f"PreSharedKey={clean_pw}",
                    ]
                else:
                    vap_lines = [
                        "enable=1",
                        f"SSID={band_ssid}",
                        "SSIDAdvertisementEnable=1",
                        f"isolateClients={iso_val}",
                        "beaconType=Basic",
                        "basicEncryptionModes=None",
                        "basicAuthenticationMode=None",
                    ]
                guest_lines = [
                    "enable=1",
                    f"LANAccessEnable={lan_val}",
                    "USBAccessEnable=0",
                    f"TCEnable={tc_on}",
                ]
                if tc_on == "1":
                    guest_lines.extend([
                        f"TCMinDownBW={eff_d_min}",
                        f"TCMaxDownBW={eff_d}",
                        f"TCMinUpBW={eff_u_min}",
                        f"TCMaxUpBW={eff_u}",
                    ])

                payload = (
                    f"[LAN_WLAN_MSSIDENTRY#{b['vap_stack']}#0,0,0,0,0,0]0,{len(vap_lines)}\r\n"
                    + "\r\n".join(vap_lines)
                    + "\r\n"
                    f"[LAN_WLAN_GUESTNET#{b['guest_stack']}#0,0,0,0,0,0]1,{len(guest_lines)}\r\n"
                    + "\r\n".join(guest_lines)
                    + "\r\n"
                )
                _, err = self._cgi_post_unlocked("2&2", payload)
                if err != 0:
                    return {"ok": False, "error": f"Failed to save Guest Wi-Fi on {b['band']} (CGI err {err})"}

            return {"ok": True, "guest_wifi": self._get_guest_wifi_unlocked()}
