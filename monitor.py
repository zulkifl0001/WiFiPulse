"""Background polling, bandwidth accounting, and fluctuation diagnosis engine."""

from __future__ import annotations

import asyncio
import re
import statistics
import threading
import time
from collections import deque
from dataclasses import asdict
from datetime import datetime
from typing import Any, Callable

from activity import (
    attribute_device_traffic,
    collapse_clean_visits,
    compute_category_breakdown,
    infer_device_activity,
)
from config import settings
from db import MonitorDB
from dns_logger import LocalDNSServer, resolve_lan_ip
from local_connections import LocalConnectionsTracker
from local_telemetry import get_local_nic_bytes, get_local_wifi_phy, lookup_vendor, ping_host
from routers.base import RouterAdapter

_RECONNECT_RESET_SEC = 90.0
_PUBLIC_DOH_DNS = frozenset({
    "8.8.8.8", "8.8.4.4",
    "1.1.1.1", "1.0.0.1",
    "9.9.9.9", "149.112.112.112",
    "208.67.222.222", "208.67.220.220",
})


def _lerp(x: float, x0: float, x1: float, y0: float, y1: float) -> float:
    if x <= x0:
        return y0
    if x >= x1:
        return y1
    return y0 + (y1 - y0) * ((x - x0) / (x1 - x0))


def _estimate_bytes(d_dl_pkts: int, d_ul_pkts: int, dt: float) -> tuple[float, float]:
    """Estimate DL/UL bytes from Wi-Fi radio packet deltas using a direction-ratio-aware B/pkt curve."""
    if d_dl_pkts <= 0 and d_ul_pkts <= 0:
        return 0.0, 0.0

    dl_pps = max(0.0, d_dl_pkts / dt)
    ul_pps = max(0.0, d_ul_pkts / dt)

    if dl_pps >= ul_pps * 1.40 and dl_pps > 5.0:
        # Download-dominant: DL carries bulk MTU frames, UL is mostly small TCP ACKs.
        if dl_pps <= 10.0:
            dl_bpp = 420.0
        elif dl_pps <= 80.0:
            dl_bpp = _lerp(dl_pps, 10.0, 80.0, 420.0, 1050.0)
        else:
            dl_bpp = _lerp(dl_pps, 80.0, 250.0, 1050.0, 1320.0)
        ul_bpp = _lerp(dl_pps, 20.0, 200.0, 220.0, 85.0)
    elif ul_pps >= dl_pps * 1.30 and ul_pps > 5.0:
        # Upload-dominant: UL carries bulk MTU frames, DL is mostly small TCP ACKs.
        if ul_pps <= 10.0:
            ul_bpp = 380.0
        elif ul_pps <= 80.0:
            ul_bpp = _lerp(ul_pps, 10.0, 80.0, 380.0, 1050.0)
        else:
            ul_bpp = _lerp(ul_pps, 80.0, 250.0, 1050.0, 1300.0)
        dl_bpp = _lerp(ul_pps, 20.0, 200.0, 260.0, 95.0)
    else:
        # Balanced / bidirectional traffic.
        dl_bpp = _lerp(dl_pps, 10.0, 250.0, 420.0, 1150.0)
        ul_bpp = _lerp(ul_pps, 10.0, 250.0, 320.0, 950.0)

    return d_dl_pkts * dl_bpp, d_ul_pkts * ul_bpp


def _int_ip_to_str(val: Any) -> str:
    """Convert TP-Link integer IPv4 strings (e.g. '3232235884') or dotted IPs into dotted IPv4."""
    if val is None:
        return ""
    s = str(val).strip()
    if not s:
        return ""
    if "." in s:
        return s
    try:
        n = int(s)
        if 0 <= n <= 0xFFFFFFFF:
            return f"{(n >> 24) & 0xFF}.{(n >> 16) & 0xFF}.{(n >> 8) & 0xFF}.{n & 0xFF}"
    except (TypeError, ValueError):
        pass
    return s


def _group_stat_entries(
    stat_entries: list[dict[str, Any]],
) -> tuple[dict[tuple[str, str], tuple[int, int]], dict[str, list[tuple[str, str]]]]:
    """Group router STAT_ENTRY rows by (mac, ip_str), summing any duplicate keys."""
    by_mac_ip: dict[tuple[str, str], tuple[int, int]] = {}
    keys_by_mac: dict[str, list[tuple[str, str]]] = {}
    for st in stat_entries:
        mac = (st.get("macAddress") or "").replace("-", ":").upper()
        if not mac:
            continue
        ip_str = _int_ip_to_str(st.get("ipAddress"))
        key = (mac, ip_str)
        dl_b = _to_int(st.get("totalBytesTx"))
        ul_b = _to_int(st.get("totalBytesRx"))
        if key in by_mac_ip:
            prev_dl, prev_ul = by_mac_ip[key]
            by_mac_ip[key] = (prev_dl + dl_b, prev_ul + ul_b)
        else:
            by_mac_ip[key] = (dl_b, ul_b)
            keys_by_mac.setdefault(mac, []).append(key)
    return by_mac_ip, keys_by_mac


def _to_int(val: Any, default: int = 0) -> int:
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


def _conn_label(conn_type: str, band_hint: str | None) -> tuple[str, str]:
    if conn_type == "0":
        return "Wired", "LAN"
    if conn_type == "3" or band_hint == "wlan5":
        return "Wi-Fi", "5GHz"
    if conn_type == "1" or band_hint == "wlan0":
        return "Wi-Fi", "2.4GHz"
    return "Wi-Fi", "2.4GHz"


class NetworkMonitor:
    """Orchestrates router + local telemetry polling, accounting, and WebSocket broadcasts."""

    def __init__(
        self,
        router: RouterAdapter,
        db: MonitorDB,
        poll_interval: float = 2.0,
        auto_enable_traffic_monitor: bool = True,
    ) -> None:
        self.router = router
        self.db = db
        self.poll_interval = max(1.0, poll_interval)
        self.auto_enable_traffic_monitor = auto_enable_traffic_monitor

        self._paused = False
        self._task: asyncio.Task[None] | None = None
        self._subscribers: set[asyncio.Queue[dict[str, Any]]] = set()
        self._on_pause_change: list[Callable[[bool], None]] = []

        self._devices: dict[str, dict[str, Any]] = self.db.load_devices()
        self._prev_assoc_pkts: dict[str, tuple[int, int]] = {}
        self._prev_stat_bytes: dict[tuple[str, str], tuple[int, int]] = {}
        self._prev_if_bytes: dict[str, tuple[int, int]] = {}
        self._prev_nic_bytes: tuple[int, int] | None = None
        self._prev_ts: float | None = None

        self._gw_rtt_window: deque[float] = deque(maxlen=30)
        self._wan_rtt_window: deque[float] = deque(maxlen=30)
        self._prev_crc_errors: int | None = None
        self._crc_delta_window: deque[int] = deque(maxlen=15)

        self._local_mac: str | None = None
        self._router_dhcp_dns_raw: str = ""
        self._strict_dns_active: bool = False
        self._auto_reverted_for_sleep: bool = False
        self._rekeyed_ip_macs: set[tuple[str, str]] = set()
        self._dns_feed: deque[dict[str, Any]] = deque(maxlen=200)
        self._last_visit_ts: dict[tuple[str, str], float] = {}

        self._dev_rate_window: dict[str, deque[tuple[float, float, float]]] = {}
        self._dev_recent_queries: dict[str, deque[dict[str, Any]]] = {}
        self._dev_activity: dict[str, dict[str, Any]] = {}
        self._dev_prev_presence: dict[str, tuple[bool, str]] = {}
        self._household_breakdown: list[dict[str, Any]] = []
        self._breakdown_poll_counter: int = 0
        self._dev_site_rates: dict[str, dict[str, dict[str, Any]]] = {}
        self._dev_site_session: dict[str, dict[str, dict[str, Any]]] = {}
        self._local_conns_cache: list[dict[str, Any]] = []
        self._local_conns_poll_counter: int = 0
        self._dns_blocked: dict[str, dict[str, Any]] = {
            row["mac"]: row for row in self.db.get_dns_blocked_devices()
        }
        self._router_banned: dict[str, dict[str, Any]] = {}
        self._last_ban_poll: float = 0.0
        self._kick_timers: dict[str, threading.Timer] = {}
        self._kicking_until: dict[str, float] = {}

        # Seed recent DNS queries for activity inference across restarts
        for row in self.db.get_recent_visits_for_seed(minutes=5):
            q_mac = row["mac"]
            self._dev_recent_queries.setdefault(q_mac, deque(maxlen=60)).append({
                "ts": row["ts"],
                "domain": row["domain"],
                "service": row["service"],
            })

        # Backfill any orphaned IP:<ip> DNS rows & seed initial presence for known devices
        for dev in self._devices.values():
            ip = dev.get("ip")
            mac = dev.get("mac")
            if ip and mac:
                self.db.rekey_ip_to_mac(ip, mac)
                self._rekeyed_ip_macs.add((ip, mac))
            if mac:
                is_on = bool(dev.get("is_online"))
                band = dev.get("band") or ""
                self._dev_prev_presence[mac] = (is_on, band)
                if is_on and not self.db.has_recent_presence(mac, hours=24):
                    self.db.record_presence_event(
                        float(dev.get("connected_since") or time.time()),
                        mac,
                        "online",
                        band=band,
                        ip=ip or "",
                    )
        bind_ip = settings.dns_bind_ip
        if not bind_ip or bind_ip == "auto":
            bind_ip = resolve_lan_ip(settings.router_host)
        self.dns_server = LocalDNSServer(
            bind_ip=bind_ip,
            port=settings.dns_port,
            upstreams=settings.dns_upstreams,
            on_query=self._on_dns_query,
        )
        self.connections_tracker = LocalConnectionsTracker(dns_ip_lookup=self.dns_server.lookup_ip)

        self._history_cache: deque[dict[str, Any]] = deque(
            self.db.get_recent_network_samples(minutes=15), maxlen=450
        )
        self._latest_state: dict[str, Any] = {
            "status": "starting",
            "paused": False,
            "devices": [],
            "summary": {},
            "diagnosis": {
                "code": "starting",
                "severity": "info",
                "title": "Connecting to router...",
                "detail": "Initializing router telemetry and local probes.",
                "recommendations": [],
            },
            "radios": [],
            "dsl": {},
            "wan": {},
            "wifi_phy": {},
            "interfaces": [],
            "router_info": {},
            "activity_breakdown": [],
            "history": list(self._history_cache),
        }

    @property
    def paused(self) -> bool:
        return self._paused

    def add_pause_listener(self, cb: Callable[[bool], None]) -> None:
        self._on_pause_change.append(cb)

    def set_paused(self, paused: bool) -> None:
        self._paused = paused
        self._latest_state["paused"] = paused
        self._broadcast(self._latest_state)
        for cb in list(self._on_pause_change):
            try:
                cb(paused)
            except Exception:
                pass

    def get_state(self) -> dict[str, Any]:
        return self._latest_state

    def _on_dns_query(self, ts: float, client_ip: str, domain: str, qtype: int, service: str) -> None:
        matches = [d for d in self._devices.values() if d.get("ip") == client_ip]
        matched_dev = next((d for d in matches if d.get("is_online")), None)
        if matched_dev is None and matches:
            matched_dev = max(matches, key=lambda d: d.get("last_seen", 0.0))
        if matched_dev is None and client_ip == "127.0.0.1" and self._local_mac:
            matched_dev = self._devices.get(self._local_mac)
        mac = matched_dev["mac"] if matched_dev else f"IP:{client_ip}"
        dev_name = (
            (matched_dev.get("nickname") or matched_dev.get("hostname") or client_ip)
            if matched_dev
            else client_ip
        )
        self.db.record_device_domain(mac, domain, service, ts)
        self._dev_recent_queries.setdefault(mac, deque(maxlen=60)).append({
            "ts": ts,
            "domain": domain,
            "service": service,
        })
        visit_key = (mac, domain)
        last_t = self._last_visit_ts.get(visit_key, 0.0)
        if ts - last_t >= 10.0:
            self._last_visit_ts[visit_key] = ts
            if len(self._last_visit_ts) > 5000:
                self._last_visit_ts.clear()
            self.db.record_dns_visit(ts, mac, client_ip, domain, service, qtype)
        self._dns_feed.appendleft({
            "ts": ts,
            "client_ip": client_ip,
            "mac": mac,
            "device_name": dev_name,
            "domain": domain,
            "service": service,
            "qtype": qtype,
        })

    def get_dns_feed(self, limit: int = 80) -> dict[str, Any]:
        return {
            "dns_status": self.dns_server.status(),
            "queries": list(self._dns_feed)[:limit],
        }

    def get_local_connections(self) -> list[dict[str, Any]]:
        return self.connections_tracker.snapshot(limit=80)

    def _dhcp_dns_info(self) -> dict[str, Any]:
        parts = [p.strip() for p in self._router_dhcp_dns_raw.split(",") if p.strip() and p.strip() != "0.0.0.0"]
        primary = parts[0] if len(parts) >= 1 else ""
        secondary = parts[1] if len(parts) >= 2 else ""
        pointing_to_this_pc = primary == self.dns_server.bind_ip
        sec_is_doh = secondary in _PUBLIC_DOH_DNS
        if pointing_to_this_pc and not secondary:
            mode = "strict"
        elif pointing_to_this_pc and sec_is_doh:
            mode = "doh_risk"
        elif pointing_to_this_pc:
            mode = "fallback"
        else:
            mode = "default"
        return {
            "raw": self._router_dhcp_dns_raw,
            "primary": primary,
            "secondary": secondary,
            "pointing_to_this_pc": pointing_to_this_pc,
            "secondary_is_public_doh": sec_is_doh,
            "mode": mode,
        }

    def set_router_lan_dns(self, mode: str | bool) -> dict[str, Any]:
        if isinstance(mode, bool):
            norm_mode = "strict" if mode else "default"
        else:
            norm_mode = (mode or "default").strip().lower()

        self._auto_reverted_for_sleep = False
        bind_ip = self.dns_server.bind_ip
        reserved = False
        ok = False
        actual = self._router_dhcp_dns_raw
        err: str | None = None

        if norm_mode in ("fallback", "strict"):
            mac = self._local_mac or get_local_wifi_phy().get("mac") or ""
            if mac:
                try:
                    reserved = self.router.ensure_dhcp_reservation(mac, bind_ip)
                except Exception:
                    reserved = False

        if norm_mode == "fallback":
            ok, actual, err = self.router.set_lan_dhcp_dns(bind_ip, settings.router_host)
            if not ok:
                wan_dns_raw = (self._latest_state.get("wan") or {}).get("dns_servers", "")
                isp_candidates = [
                    d.strip() for d in wan_dns_raw.split(",")
                    if d.strip() and d.strip() not in _PUBLIC_DOH_DNS
                ]
                if isp_candidates:
                    ok, actual, err = self.router.set_lan_dhcp_dns(bind_ip, isp_candidates[0])
            if ok:
                self._strict_dns_active = False
        elif norm_mode == "strict":
            ok, actual, err = self.router.set_lan_dhcp_dns(bind_ip, "")
            if not ok:
                ok, actual, err = self.router.set_lan_dhcp_dns(bind_ip, bind_ip)
            if ok:
                self._strict_dns_active = True
        else:
            ok, actual, err = self.router.set_lan_dhcp_dns("8.8.8.8", "1.1.1.1")
            if ok:
                self._strict_dns_active = False

        if ok and actual:
            self._router_dhcp_dns_raw = actual
        info = self._dhcp_dns_info()
        return {"ok": ok, "reserved": reserved, "error": err, **info}

    def revert_router_dns_if_pointing_here(self, for_sleep: bool = False) -> bool:
        """Restore router LAN DHCP DNS to 8.8.8.8, 1.1.1.1 if currently pointing to this PC."""
        info = self._dhcp_dns_info()
        if not (self._strict_dns_active or info.get("pointing_to_this_pc")):
            return False
        try:
            ok, actual, _ = self.router.set_lan_dhcp_dns("8.8.8.8", "1.1.1.1")
            if ok:
                if actual:
                    self._router_dhcp_dns_raw = actual
                else:
                    self._router_dhcp_dns_raw = "8.8.8.8,1.1.1.1"
                self._strict_dns_active = False
                if for_sleep:
                    self._auto_reverted_for_sleep = True
                return True
        except Exception:
            pass
        return False

    def restore_lan_dns_on_wake(self) -> bool:
        """Re-apply strict LAN DNS after Windows wakes if we auto-reverted before sleep."""
        if not self._auto_reverted_for_sleep:
            return False
        self._auto_reverted_for_sleep = False
        try:
            res = self.set_router_lan_dns("strict")
            return bool(res.get("ok"))
        except Exception:
            return False

    def set_router(self, new_router: RouterAdapter) -> None:
        """Hot-swap the active router adapter (e.g. Universal Mode -> TP-Link Mode)."""
        old = self.router
        self.router = new_router
        self._last_ban_poll = 0.0
        self._router_banned = {}
        try:
            old.logout()
        except Exception:
            pass

    def _sync_dns_blocked_ips(self) -> None:
        local_ip = self._devices.get(self._local_mac, {}).get("ip", "") if self._local_mac else ""
        blocked_ips: set[str] = set()
        now = time.time()
        for mac, info in self._dns_blocked.items():
            if mac == self._local_mac:
                continue
            dev = self._devices.get(mac)
            ip = (dev.get("ip") if dev else None) or info.get("ip", "")
            if ip and ip != local_ip and ip != self.router.host and ip != "127.0.0.1":
                blocked_ips.add(ip)
        for mac, until in list(self._kicking_until.items()):
            if until <= now or mac == self._local_mac:
                continue
            dev = self._devices.get(mac)
            ip = dev.get("ip", "") if dev else ""
            if ip and ip != local_ip and ip != self.router.host and ip != "127.0.0.1":
                blocked_ips.add(ip)
        self.dns_server.set_blocked_ips(blocked_ips)

    def _validate_target_mac(self, mac: str) -> tuple[str, str | None]:
        clean = mac.replace("-", ":").upper().strip()
        if not re.match(r"^(?:[0-9A-F]{2}:){5}[0-9A-F]{2}$", clean):
            return clean, "Invalid MAC address"
        if self._local_mac and clean == self._local_mac.upper():
            return clean, "Cannot block or kick This PC"
        return clean, None

    def set_dns_block(self, mac: str, blocked: bool) -> dict[str, Any]:
        clean_mac, err = self._validate_target_mac(mac)
        if err:
            return {"ok": False, "error": err}
        dev = self._devices.get(clean_mac, {})
        ip = str(dev.get("ip") or "")
        name = str(dev.get("nickname") or dev.get("hostname") or clean_mac)
        self.db.set_dns_blocked(clean_mac, ip, name, blocked)
        if blocked:
            self._dns_blocked[clean_mac] = {
                "mac": clean_mac,
                "ip": ip,
                "display_name": name,
                "dns_blocked": 1,
                "updated_at": time.time(),
            }
        else:
            self._dns_blocked.pop(clean_mac, None)
        self._sync_dns_blocked_ips()
        return {"ok": True, "mac": clean_mac, "dns_blocked": blocked}

    def _cancel_kick_timer(self, mac: str) -> None:
        t = self._kick_timers.pop(mac, None)
        if t is not None:
            t.cancel()
        if self._kicking_until.pop(mac, None) is not None:
            self._sync_dns_blocked_ips()

    def ban_device(self, mac: str) -> dict[str, Any]:
        clean_mac, err = self._validate_target_mac(mac)
        if err:
            return {"ok": False, "error": err}
        self._cancel_kick_timer(clean_mac)
        if not self.router.capabilities.access_control:
            return {"ok": False, "error": "Router MAC blocking is not supported in Universal LAN Mode"}
        dev = self._devices.get(clean_mac, {})
        name = str(dev.get("nickname") or dev.get("hostname") or "Device")
        res = self.router.ban_device(clean_mac, name=name)
        if res.get("ok"):
            self._router_banned[clean_mac] = {"mac": clean_mac, "name": name}
            self._last_ban_poll = time.time()
        return res

    def unban_device(self, mac: str) -> dict[str, Any]:
        clean_mac = mac.replace("-", ":").upper().strip()
        self._cancel_kick_timer(clean_mac)
        if not self.router.capabilities.access_control:
            return {"ok": False, "error": "Router MAC blocking is not supported in Universal LAN Mode"}
        res = self.router.unban_device(clean_mac)
        if res.get("ok"):
            self._router_banned.pop(clean_mac, None)
            self._last_ban_poll = time.time()
        return res

    def kick_device(self, mac: str, duration_sec: int = 60) -> dict[str, Any]:
        clean_mac, err = self._validate_target_mac(mac)
        if err:
            return {"ok": False, "error": err}
        if not self.router.capabilities.access_control:
            return {"ok": False, "error": "Router kick is not supported in Universal LAN Mode"}
        native_res = self.router.kick_device_native(clean_mac)
        if native_res is not None:
            if native_res.get("ok"):
                self._kicking_until[clean_mac] = time.time() + float(native_res.get("kicking_sec") or 5)
            return native_res
        dur = max(1, min(300, int(duration_sec)))
        self._cancel_kick_timer(clean_mac)
        dev = self._devices.get(clean_mac, {})
        name = str(dev.get("nickname") or dev.get("hostname") or "Device")
        res = self.router.ban_device(clean_mac, name=name)
        if not res.get("ok"):
            return res
        self._router_banned[clean_mac] = {"mac": clean_mac, "name": name}
        self._last_ban_poll = time.time()
        self._kicking_until[clean_mac] = time.time() + dur
        self._sync_dns_blocked_ips()

        def _auto_unban() -> None:
            try:
                for attempt in range(3):
                    try:
                        ures = self.router.unban_device(clean_mac)
                        if ures.get("ok"):
                            self._router_banned.pop(clean_mac, None)
                            self._last_ban_poll = time.time()
                            break
                    except Exception:
                        pass
                    if attempt < 2:
                        time.sleep(1.5)
            finally:
                self._kick_timers.pop(clean_mac, None)
                self._kicking_until.pop(clean_mac, None)
                self._sync_dns_blocked_ips()

        timer = threading.Timer(float(dur), _auto_unban)
        timer.daemon = True
        self._kick_timers[clean_mac] = timer
        timer.start()
        return {"ok": True, "mac": clean_mac, "kicking_sec": dur}

    def kick_all_devices(self, duration_sec: int = 10) -> dict[str, Any]:
        if not self.router.capabilities.access_control:
            return {"ok": False, "error": "Router kick is not supported in Universal LAN Mode"}
        dur = max(1, min(300, int(duration_sec)))
        now = time.time()
        items: list[tuple[str, str]] = []
        name_by_mac: dict[str, str] = {}
        for dev in list(self._devices.values()):
            if not dev.get("is_online"):
                continue
            raw_mac = str(dev.get("mac") or "")
            clean_mac, err = self._validate_target_mac(raw_mac)
            if err:
                continue
            if clean_mac in self._router_banned and self._kicking_until.get(clean_mac, 0.0) <= now:
                continue
            name = str(dev.get("nickname") or dev.get("hostname") or "Device")
            items.append((clean_mac, name))
            name_by_mac[clean_mac] = name

        if not items:
            return {"ok": False, "error": "No other online devices to reconnect"}

        for clean_mac, _ in items:
            self._cancel_kick_timer(clean_mac)

        res = self.router.ban_devices_batch(items)
        if not res.get("ok"):
            errs = res.get("errors") or []
            return {"ok": False, "error": errs[0] if errs else "Failed to block devices on router"}

        banned_macs: list[str] = list(res.get("banned") or [])
        expiry = time.time() + dur
        for clean_mac in banned_macs:
            self._router_banned[clean_mac] = {"mac": clean_mac, "name": name_by_mac.get(clean_mac, "Device")}
            self._kicking_until[clean_mac] = expiry
        self._last_ban_poll = time.time()
        self._sync_dns_blocked_ips()

        def _auto_unban_batch() -> None:
            pending = [m for m in banned_macs if m in self._kicking_until]
            try:
                for attempt in range(3):
                    if not pending:
                        break
                    try:
                        ures = self.router.unban_devices_batch(pending)
                        unbanned_now = set(ures.get("unbanned") or [])
                        for um in unbanned_now:
                            self._router_banned.pop(um, None)
                            self._kicking_until.pop(um, None)
                        if ures.get("ok"):
                            for um in pending:
                                self._router_banned.pop(um, None)
                                self._kicking_until.pop(um, None)
                            self._last_ban_poll = time.time()
                            break
                        pending = [m for m in pending if m not in unbanned_now]
                    except Exception:
                        pass
                    if attempt < 2 and pending:
                        time.sleep(1.5)
            finally:
                for m in banned_macs:
                    self._kick_timers.pop(m, None)
                    self._kicking_until.pop(m, None)
                self._sync_dns_blocked_ips()

        timer = threading.Timer(float(dur), _auto_unban_batch)
        timer.daemon = True
        for clean_mac in banned_macs:
            self._kick_timers[clean_mac] = timer
        timer.start()
        return {"ok": True, "count": len(banned_macs), "macs": banned_macs, "kicking_sec": dur}

    def get_device_activity(self, mac: str) -> dict[str, Any]:
        clean_mac = mac.replace("-", ":").upper().strip()
        domains = self.db.get_device_domains(clean_mac, limit=100)
        recent_visits = self.db.get_dns_visits(mac=clean_mac, minutes=1440, limit=120)
        is_local = bool(self._local_mac and clean_mac == self._local_mac)
        conns = self.connections_tracker.snapshot(limit=60) if is_local else []
        dev = self._devices.get(clean_mac, {})
        presence_24h = self.db.get_presence_timeline(
            clean_mac,
            hours=24,
            is_online_now=bool(dev.get("is_online")),
            current_band=dev.get("band") or "",
            connected_since=dev.get("connected_since"),
        )
        return {
            "mac": clean_mac,
            "is_this_pc": is_local,
            "dns_status": self.dns_server.status(),
            "activity": self._dev_activity.get(clean_mac),
            "category_breakdown": compute_category_breakdown(domains),
            "clean_visits": collapse_clean_visits(recent_visits)[:40],
            "presence_24h": presence_24h,
            "domains": domains[:50],
            "recent_visits": recent_visits[:50],
            "connections": conns,
        }

    def get_device_site_usage(self, mac: str, range_key: str = "today") -> dict[str, Any]:
        clean_mac = mac.replace("-", ":").upper().strip()
        rk = (range_key or "today").strip().lower()
        if rk not in ("session", "today", "7d", "30d"):
            rk = "today"

        if rk == "session":
            base_rows = [dict(r) for r in self._dev_site_session.get(clean_mac, {}).values()]
        else:
            days_map = {"today": 1, "7d": 7, "30d": 30}
            base_rows = self.db.get_device_site_usage(clean_mac, days=days_map[rk], limit=40)

        live_map = self._dev_site_rates.get(clean_mac, {})
        merged: dict[str, dict[str, Any]] = {}
        for row in base_rows:
            site = row["site"]
            merged[site] = {
                "site": site,
                "service": row.get("service", site),
                "category": row.get("category", "Web & Apps"),
                "dl_bytes": float(row.get("dl_bytes") or 0.0),
                "ul_bytes": float(row.get("ul_bytes") or 0.0),
                "active_sec": float(row.get("active_sec") or 0.0),
                "last_seen": float(row.get("last_seen") or 0.0),
                "current_dl_bps": 0.0,
                "current_ul_bps": 0.0,
                "is_active_now": False,
            }

        now = time.time()
        total_cur_dl = 0.0
        total_cur_ul = 0.0
        for site, live in live_map.items():
            cur_dl = float(live.get("dl_bps") or 0.0)
            cur_ul = float(live.get("ul_bps") or 0.0)
            total_cur_dl += cur_dl
            total_cur_ul += cur_ul
            entry = merged.get(site)
            if entry is None:
                entry = {
                    "site": site,
                    "service": live.get("service", site),
                    "category": live.get("category", "Web & Apps"),
                    "dl_bytes": 0.0,
                    "ul_bytes": 0.0,
                    "active_sec": 0.0,
                    "last_seen": now,
                    "current_dl_bps": 0.0,
                    "current_ul_bps": 0.0,
                    "is_active_now": False,
                }
                merged[site] = entry
            entry["current_dl_bps"] = round(cur_dl, 1)
            entry["current_ul_bps"] = round(cur_ul, 1)
            entry["is_active_now"] = (cur_dl + cur_ul) >= 5000.0

        total_dl = sum(r["dl_bytes"] for r in merged.values())
        total_ul = sum(r["ul_bytes"] for r in merged.values())
        total_all = total_dl + total_ul

        sites_out = []
        for r in merged.values():
            tot = r["dl_bytes"] + r["ul_bytes"]
            r["dl_bytes"] = round(r["dl_bytes"])
            r["ul_bytes"] = round(r["ul_bytes"])
            r["total_bytes"] = round(tot)
            r["active_sec"] = round(r["active_sec"])
            r["pct"] = round((tot / total_all) * 100.0, 1) if total_all > 0 else 0.0
            sites_out.append(r)

        sites_out.sort(key=lambda x: (-x["total_bytes"], -(x["current_dl_bps"] + x["current_ul_bps"]), x["site"]))
        return {
            "mac": clean_mac,
            "range": rk,
            "total_dl_bytes": round(total_dl),
            "total_ul_bytes": round(total_ul),
            "total_bytes": round(total_all),
            "current_dl_bps": round(total_cur_dl, 1),
            "current_ul_bps": round(total_cur_ul, 1),
            "sites": sites_out[:40],
        }

    def get_device_visits(
        self,
        mac: str | None = None,
        minutes: int = 1440,
        limit: int = 200,
        search: str = "",
        hide_noise: bool = False,
        clean_sites: bool = False,
    ) -> dict[str, Any]:
        clean_mac = mac.replace("-", ":").upper().strip() if mac and mac.strip() else None
        fetch_limit = min(limit * 4, 800) if clean_sites else limit
        visits = self.db.get_dns_visits(
            mac=clean_mac,
            minutes=minutes,
            limit=fetch_limit,
            search=search,
            hide_noise=True if clean_sites else hide_noise,
        )
        if clean_sites:
            visits = collapse_clean_visits(visits, dedupe_window_sec=90.0)[:limit]
        for v in visits:
            dev = self._devices.get(v["mac"])
            v["device_name"] = (
                (dev.get("nickname") or dev.get("hostname") or v["client_ip"])
                if dev
                else v["client_ip"]
            )
        top_domains = self.db.get_device_domains(clean_mac, limit=25) if clean_mac else []
        return {
            "dns_status": self.dns_server.status(),
            "visits": visits,
            "top_domains": top_domains,
        }

    def subscribe(self) -> asyncio.Queue[dict[str, Any]]:
        q: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=10)
        self._subscribers.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue[dict[str, Any]]) -> None:
        self._subscribers.discard(q)

    def _broadcast(self, payload: dict[str, Any]) -> None:
        for q in list(self._subscribers):
            if q.full():
                try:
                    q.get_nowait()
                except asyncio.QueueEmpty:
                    pass
            try:
                q.put_nowait(payload)
            except asyncio.QueueFull:
                pass

    def update_nickname(self, mac: str, nickname: str | None) -> bool:
        clean_mac = mac.replace("-", ":").upper().strip()
        ok = self.db.set_nickname(clean_mac, nickname)
        if clean_mac in self._devices:
            self._devices[clean_mac]["nickname"] = nickname.strip() if nickname and nickname.strip() else None
        for d in self._latest_state.get("devices", []):
            if d["mac"] == clean_mac:
                d["nickname"] = self._devices[clean_mac]["nickname"]
                d["display_name"] = d["nickname"] or d["hostname"] or clean_mac
        return ok

    def reset_sessions(self) -> None:
        now = time.time()
        self.db.reset_sessions(now)
        self._dev_site_session.clear()
        for dev in self._devices.values():
            if dev.get("is_online"):
                dev["connected_since"] = now
            dev["session_dl_bytes"] = 0.0
            dev["session_ul_bytes"] = 0.0
            dev["session_dl_pkts"] = 0
            dev["session_ul_pkts"] = 0

    async def start(self) -> None:
        if settings.dns_enabled:
            await self.dns_server.start()
        if self.auto_enable_traffic_monitor and self.router.capabilities.traffic_monitor_toggle:
            try:
                await asyncio.to_thread(self.router.set_traffic_monitor, True)
            except Exception:
                pass
        self._task = asyncio.create_task(self._loop())

    async def stop(self) -> None:
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
        await asyncio.to_thread(self.revert_router_dns_if_pointing_here, False)
        await self.dns_server.stop()
        self.connections_tracker.close()
        await asyncio.to_thread(self.router.logout)
        self.db.close()

    async def _loop(self) -> None:
        while True:
            t0 = time.monotonic()
            if not self._paused:
                try:
                    state = await asyncio.to_thread(self._collect_once)
                    self._latest_state = state
                    self._broadcast(state)
                except Exception as exc:
                    err_state = dict(self._latest_state)
                    err_state["status"] = "error"
                    err_state["error"] = str(exc)
                    err_state["diagnosis"] = {
                        "code": "router_error",
                        "severity": "danger",
                        "title": "Router Connection Error - Retrying...",
                        "detail": str(exc),
                        "recommendations": [],
                    }
                    dns_st = self.dns_server.status()
                    dns_st["upstreams"] = list(self.dns_server.upstreams)
                    dns_st["router_dhcp_dns"] = self._dhcp_dns_info()
                    err_state["dns_status"] = dns_st
                    self._latest_state = err_state
                    self._broadcast(err_state)
            elapsed = time.monotonic() - t0
            target_interval = self.poll_interval if len(self._subscribers) > 0 else max(self.poll_interval, 5.0)
            await asyncio.sleep(max(0.3, target_interval - elapsed))

    def _collect_once(self) -> dict[str, Any]:
        now = time.time()
        dt = (now - self._prev_ts) if self._prev_ts is not None else self.poll_interval
        dt = max(0.5, min(dt, 30.0))

        # Gather router + local telemetry
        router_data = self.router.poll()
        if (
            self.auto_enable_traffic_monitor
            and self.router.capabilities.traffic_monitor_toggle
            and not router_data.get("traffic_monitor_enabled")
        ):
            try:
                self.router.set_traffic_monitor(True)
            except Exception:
                pass
        phy = get_local_wifi_phy()
        local_mac = phy.get("mac")
        nic = get_local_nic_bytes(local_mac)
        if not local_mac and nic.get("mac"):
            local_mac = nic["mac"]
        if local_mac:
            self._local_mac = local_mac

        gw_rtt = ping_host(settings.router_host, timeout_ms=800)
        wan_rtt = ping_host("1.1.1.1", timeout_ms=1000)
        if gw_rtt is not None:
            self._gw_rtt_window.append(gw_rtt)
        if wan_rtt is not None:
            self._wan_rtt_window.append(wan_rtt)

        # Map assoc_devs by MAC
        assoc_by_mac: dict[str, dict[str, Any]] = {}
        for a in router_data.get("assoc_devs", []):
            mac = (a.get("associatedDeviceMACAddress") or "").replace("-", ":").upper()
            if not mac:
                continue
            assoc_by_mac[mac] = {
                "dl_pkts": _to_int(a.get("X_TP_TotalPacketsSent")),
                "ul_pkts": _to_int(a.get("X_TP_TotalPacketsReceived")),
                "iface": a.get("X_TP_HostName", ""),
            }

        # Map STAT_ENTRY by (mac, ip_str) to prevent duplicate-IP rows from causing negative deltas
        stat_by_mac_ip, stat_keys_by_mac = _group_stat_entries(router_data.get("stat_entries", []))

        # Map IF_STS_ENTRY by name (for interface-level byte calibration)
        if_deltas: dict[str, tuple[int, int]] = {}
        interfaces_out: list[dict[str, Any]] = []
        for it in router_data.get("if_sts", []):
            name = it.get("name", "")
            rx = _to_int(it.get("bytesRx"))
            tx = _to_int(it.get("bytesTx"))
            prev = self._prev_if_bytes.get(name)
            d_rx = max(0, rx - prev[0]) if prev else 0
            d_tx = max(0, tx - prev[1]) if prev else 0
            self._prev_if_bytes[name] = (rx, tx)
            if_deltas[name] = (d_rx, d_tx)
            interfaces_out.append({
                "name": name,
                "bytes_rx": rx,
                "bytes_tx": tx,
                "pkts_rx": _to_int(it.get("pktsRx")),
                "pkts_tx": _to_int(it.get("pktsTx")),
                "errs_rx": _to_int(it.get("errsRx")),
                "errs_tx": _to_int(it.get("errsTx")),
                "drops_rx": _to_int(it.get("dropsRx")),
                "drops_tx": _to_int(it.get("dropsTx")),
            })

        # Local NIC 64-bit byte deltas
        cur_nic = (nic.get("in_octets", 0), nic.get("out_octets", 0))
        if self._prev_nic_bytes is not None and (cur_nic[0] > 0 or cur_nic[1] > 0):
            nic_dl_delta = max(0, cur_nic[0] - self._prev_nic_bytes[0])
            nic_ul_delta = max(0, cur_nic[1] - self._prev_nic_bytes[1])
        else:
            nic_dl_delta = 0
            nic_ul_delta = 0
        self._prev_nic_bytes = cur_nic

        # Process active hosts
        seen_macs: set[str] = set()
        raw_hosts: list[dict[str, Any]] = []
        band_pkt_totals: dict[str, list[int]] = {"wlan0": [0, 0], "wlan5": [0, 0]}

        for h in router_data.get("hosts", []):
            mac = (h.get("MACAddress") or "").replace("-", ":").upper()
            if not mac:
                continue
            is_active = h.get("active") == "1"
            assoc = assoc_by_mac.get(mac)
            if not is_active and assoc is None:
                continue
            seen_macs.add(mac)

            iface = assoc["iface"] if assoc else ""
            conn_type, band = _conn_label(h.get("X_TP_ConnType", ""), iface)
            if not iface and conn_type == "Wi-Fi":
                iface = "wlan5" if band == "5GHz" else "wlan0"

            cur_dl_pkts = assoc["dl_pkts"] if assoc else 0
            cur_ul_pkts = assoc["ul_pkts"] if assoc else 0
            prev_pkts = self._prev_assoc_pkts.get(mac)
            is_first_poll_for_mac = prev_pkts is None
            if prev_pkts is None:
                d_dl_pkts = 0
                d_ul_pkts = 0
            else:
                d_dl_pkts = cur_dl_pkts - prev_pkts[0] if cur_dl_pkts >= prev_pkts[0] else cur_dl_pkts
                d_ul_pkts = cur_ul_pkts - prev_pkts[1] if cur_ul_pkts >= prev_pkts[1] else cur_ul_pkts
            self._prev_assoc_pkts[mac] = (cur_dl_pkts, cur_ul_pkts)

            if iface in band_pkt_totals and mac != local_mac:
                band_pkt_totals[iface][0] += d_dl_pkts
                band_pkt_totals[iface][1] += d_ul_pkts

            raw_hosts.append({
                "mac": mac,
                "ip": h.get("IPAddress", ""),
                "hostname": h.get("hostName", "") or "Unknown",
                "lease_sec": _to_int(h.get("leaseTimeRemaining")),
                "conn_type": conn_type,
                "band": band,
                "iface": iface,
                "has_assoc": assoc is not None,
                "is_first_poll_for_mac": is_first_poll_for_mac,
                "cur_dl_pkts": cur_dl_pkts,
                "cur_ul_pkts": cur_ul_pkts,
                "d_dl_pkts": d_dl_pkts,
                "d_ul_pkts": d_ul_pkts,
            })

        # Compute byte deltas per device and update DB records
        upsert_rows: list[dict[str, Any]] = []
        device_sample_rows: list[tuple[float, str, float, float]] = []
        devices_out: list[dict[str, Any]] = []
        tick_bytes_by_mac: dict[str, tuple[float, float]] = {}
        total_dl_bps = 0.0
        total_ul_bps = 0.0

        for rh in raw_hosts:
            mac = rh["mac"]
            existing = self._devices.get(mac)
            vendor, is_priv = lookup_vendor(mac)

            if existing is None:
                dev = {
                    "mac": mac,
                    "nickname": None,
                    "hostname": rh["hostname"],
                    "ip": rh["ip"],
                    "vendor": vendor,
                    "is_private_mac": 1 if is_priv else 0,
                    "conn_type": rh["conn_type"],
                    "band": rh["band"],
                    "first_seen": now,
                    "connected_since": now,
                    "last_seen": now,
                    "is_online": 1,
                    "session_dl_bytes": 0.0,
                    "session_ul_bytes": 0.0,
                    "session_dl_pkts": 0,
                    "session_ul_pkts": 0,
                    "total_dl_bytes": 0.0,
                    "total_ul_bytes": 0.0,
                    "total_dl_pkts": 0,
                    "total_ul_pkts": 0,
                    "router_assoc_dl_pkts": rh["cur_dl_pkts"],
                    "router_assoc_ul_pkts": rh["cur_ul_pkts"],
                }
            else:
                dev = dict(existing)
                was_offline_long = (not dev.get("is_online")) and (now - dev.get("last_seen", now) > _RECONNECT_RESET_SEC)
                if was_offline_long:
                    dev["connected_since"] = now
                    dev["session_dl_bytes"] = 0.0
                    dev["session_ul_bytes"] = 0.0
                    dev["session_dl_pkts"] = 0
                    dev["session_ul_pkts"] = 0
                    self._dev_site_session.pop(mac, None)
                dev["hostname"] = rh["hostname"]
                dev["ip"] = rh["ip"]
                dev["vendor"] = vendor
                dev["is_private_mac"] = 1 if is_priv else 0
                dev["conn_type"] = rh["conn_type"]
                dev["band"] = rh["band"]
                dev["last_seen"] = now
                dev["is_online"] = 1
                dev["router_assoc_dl_pkts"] = rh["cur_dl_pkts"]
                dev["router_assoc_ul_pkts"] = rh["cur_ul_pkts"]

            # Sleep/restart catch-up from persisted router radio packet counters
            if (
                rh["is_first_poll_for_mac"]
                and existing is not None
                and existing.get("router_assoc_dl_pkts", 0) > 0
                and (now - existing.get("last_seen", now)) < 86400
            ):
                prev_r_dl = existing.get("router_assoc_dl_pkts", 0)
                prev_r_ul = existing.get("router_assoc_ul_pkts", 0)
                if rh["cur_dl_pkts"] >= prev_r_dl:
                    catch_dl_pkts = rh["cur_dl_pkts"] - prev_r_dl
                    dev["session_dl_pkts"] += catch_dl_pkts
                    dev["total_dl_pkts"] += catch_dl_pkts
                    dev["session_dl_bytes"] += catch_dl_pkts * 950.0
                    dev["total_dl_bytes"] += catch_dl_pkts * 950.0
                if rh["cur_ul_pkts"] >= prev_r_ul:
                    catch_ul_pkts = rh["cur_ul_pkts"] - prev_r_ul
                    dev["session_ul_pkts"] += catch_ul_pkts
                    dev["total_ul_pkts"] += catch_ul_pkts
                    dev["session_ul_bytes"] += catch_ul_pkts * 450.0
                    dev["total_ul_bytes"] += catch_ul_pkts * 450.0

            # Byte delta source priority (Hardware-NAT safe):
            # 1) Local laptop 64-bit Win32 NIC counters ("exact")
            # 2) Router STAT_ENTRY when Hardware NAT is off and it captures >=50% of estimated traffic ("router-exact")
            # 3) Router Wi-Fi radio packet counters ("radio-est") - NOT bypassed by Hardware NAT
            # 4) Universal LAN Mode fallback ("lan-arp")
            accuracy = "radio-est" if self.router.capabilities.per_device_bandwidth else "lan-arp"
            d_dl_bytes = 0.0
            d_ul_bytes = 0.0

            st_dl_delta = 0.0
            st_ul_delta = 0.0
            has_prev_stat = False
            for st_key in stat_keys_by_mac.get(mac, []):
                cur_st_dl, cur_st_ul = stat_by_mac_ip[st_key]
                prev_st = self._prev_stat_bytes.get(st_key)
                self._prev_stat_bytes[st_key] = (cur_st_dl, cur_st_ul)
                if prev_st is not None:
                    st_dl_delta += float(max(0, cur_st_dl - prev_st[0]))
                    st_ul_delta += float(max(0, cur_st_ul - prev_st[1]))
                    has_prev_stat = True

            if mac == local_mac and self._prev_ts is not None:
                d_dl_bytes = float(nic_dl_delta)
                d_ul_bytes = float(nic_ul_delta)
                accuracy = "exact"
            elif self.router.capabilities.per_device_bandwidth and (rh["conn_type"] == "Wi-Fi" or rh["has_assoc"]):
                est_dl, est_ul = _estimate_bytes(rh["d_dl_pkts"], rh["d_ul_pkts"], dt)
                st_total = st_dl_delta + st_ul_delta
                est_total = est_dl + est_ul
                if has_prev_stat and st_total > 0.0 and (est_total <= 0.0 or st_total >= 0.5 * est_total):
                    d_dl_bytes, d_ul_bytes = st_dl_delta, st_ul_delta
                    accuracy = "router-exact"
                else:
                    d_dl_bytes, d_ul_bytes = est_dl, est_ul
                    accuracy = "radio-est"
            elif has_prev_stat:
                d_dl_bytes = st_dl_delta
                d_ul_bytes = st_ul_delta
                accuracy = "router-exact"
            elif not self.router.capabilities.per_device_bandwidth:
                accuracy = "lan-arp"

            dev["session_dl_bytes"] += d_dl_bytes
            dev["session_ul_bytes"] += d_ul_bytes
            dev["session_dl_pkts"] += rh["d_dl_pkts"]
            dev["session_ul_pkts"] += rh["d_ul_pkts"]
            dev["total_dl_bytes"] += d_dl_bytes
            dev["total_ul_bytes"] += d_ul_bytes
            dev["total_dl_pkts"] += rh["d_dl_pkts"]
            dev["total_ul_pkts"] += rh["d_ul_pkts"]

            dl_bps = (d_dl_bytes * 8.0) / dt
            ul_bps = (d_ul_bytes * 8.0) / dt
            total_dl_bps += dl_bps
            total_ul_bps += ul_bps

            self._devices[mac] = dev
            upsert_rows.append(dev)
            tick_bytes_by_mac[mac] = (d_dl_bytes, d_ul_bytes)
            device_sample_rows.append((now, mac, dl_bps, ul_bps))

            devices_out.append({
                "mac": mac,
                "ip": dev["ip"],
                "hostname": dev["hostname"],
                "nickname": dev["nickname"],
                "display_name": dev["nickname"] or dev["hostname"] or mac,
                "vendor": dev["vendor"],
                "is_private_mac": bool(dev["is_private_mac"]),
                "is_this_pc": mac == local_mac,
                "conn_type": dev["conn_type"],
                "band": dev["band"],
                "is_online": True,
                "connected_since": dev["connected_since"],
                "connected_duration_sec": max(0, int(now - dev["connected_since"])),
                "dl_bps": round(dl_bps, 1),
                "ul_bps": round(ul_bps, 1),
                "dl_pps": round(rh["d_dl_pkts"] / dt, 1),
                "ul_pps": round(rh["d_ul_pkts"] / dt, 1),
                "session_dl_bytes": round(dev["session_dl_bytes"]),
                "session_ul_bytes": round(dev["session_ul_bytes"]),
                "total_dl_bytes": round(dev["total_dl_bytes"]),
                "total_ul_bytes": round(dev["total_ul_bytes"]),
                "router_assoc_dl_pkts": dev["router_assoc_dl_pkts"],
                "router_assoc_ul_pkts": dev["router_assoc_ul_pkts"],
                "accuracy": accuracy,
                "dns_blocked": mac in self._dns_blocked,
                "router_banned": mac in self._router_banned,
                "is_kicking": self._kicking_until.get(mac, 0.0) > now,
            })

        # Mark offline devices
        for mac, dev in list(self._devices.items()):
            if mac not in seen_macs:
                if dev.get("is_online"):
                    dev["is_online"] = 0
                    upsert_rows.append(dev)
                devices_out.append({
                    "mac": mac,
                    "ip": dev.get("ip", ""),
                    "hostname": dev.get("hostname", "Unknown"),
                    "nickname": dev.get("nickname"),
                    "display_name": dev.get("nickname") or dev.get("hostname") or mac,
                    "vendor": dev.get("vendor", "Unknown"),
                    "is_private_mac": bool(dev.get("is_private_mac")),
                    "is_this_pc": mac == local_mac,
                    "conn_type": dev.get("conn_type", "Wi-Fi"),
                    "band": dev.get("band", "2.4GHz"),
                    "is_online": False,
                    "connected_since": dev.get("connected_since", now),
                    "connected_duration_sec": 0,
                    "dl_bps": 0.0,
                    "ul_bps": 0.0,
                    "dl_pps": 0.0,
                    "ul_pps": 0.0,
                    "session_dl_bytes": round(dev.get("session_dl_bytes", 0)),
                    "session_ul_bytes": round(dev.get("session_ul_bytes", 0)),
                    "total_dl_bytes": round(dev.get("total_dl_bytes", 0)),
                    "total_ul_bytes": round(dev.get("total_ul_bytes", 0)),
                    "router_assoc_dl_pkts": dev.get("router_assoc_dl_pkts", 0),
                    "router_assoc_ul_pkts": dev.get("router_assoc_ul_pkts", 0),
                    "accuracy": "offline",
                    "dns_blocked": mac in self._dns_blocked,
                    "router_banned": mac in self._router_banned,
                    "is_kicking": self._kicking_until.get(mac, 0.0) > now,
                })

        self.db.upsert_devices(upsert_rows)

        # DSL & WAN info
        dsl_up = next((d for d in router_data.get("dsl_cfg", []) if d.get("status") == "Up"), {})
        dsl_stats = router_data.get("dsl_stats", {})
        crc_total = _to_int(dsl_stats.get("CRCErrors"))
        crc_delta = max(0, crc_total - self._prev_crc_errors) if self._prev_crc_errors is not None else 0
        self._prev_crc_errors = crc_total
        self._crc_delta_window.append(crc_delta)

        dsl_info = {
            "status": dsl_up.get("status", "Down"),
            "modulation": dsl_up.get("modulationType", ""),
            "down_sync_kbps": _to_int(dsl_up.get("downstreamCurrRate")),
            "up_sync_kbps": _to_int(dsl_up.get("upstreamCurrRate")),
            "down_max_kbps": _to_int(dsl_up.get("downstreamMaxRate")),
            "up_max_kbps": _to_int(dsl_up.get("upstreamMaxRate")),
            "snr_down_db": round(_to_int(dsl_up.get("downstreamNoiseMargin")) / 10.0, 1),
            "snr_up_db": round(_to_int(dsl_up.get("upstreamNoiseMargin")) / 10.0, 1),
            "atten_down_db": round(_to_int(dsl_up.get("downstreamAttenuation")) / 10.0, 1),
            "crc_errors": crc_total,
            "crc_delta_recent": sum(self._crc_delta_window),
            "fec_errors": _to_int(dsl_stats.get("FECErrors")),
            "errored_secs": _to_int(dsl_stats.get("erroredSecs")),
            "uptime_sec": _to_int(dsl_up.get("X_TP_UpTime")),
        }

        wan_ppp = next((w for w in router_data.get("wan_ppp", []) if w.get("enable") == "1"), {})
        wan_info = {
            "status": wan_ppp.get("connectionStatus", "Unknown"),
            "external_ip": wan_ppp.get("externalIPAddress", ""),
            "uptime_sec": _to_int(wan_ppp.get("uptime")),
            "dns_servers": wan_ppp.get("DNSServers", ""),
        }

        radios_out = [
            {
                "name": w.get("name", ""),
                "ssid": w.get("SSID", ""),
                "bssid": w.get("BSSID", ""),
                "band": w.get("X_TP_Band", ""),
                "channel": _to_int(w.get("channel")),
                "bandwidth": w.get("X_TP_Bandwidth", ""),
                "standard": w.get("standard", ""),
                "status": w.get("status", ""),
                "clients": _to_int(w.get("totalAssociations")),
            }
            for w in router_data.get("wlans", [])
        ]

        dev_info = router_data.get("device_info", {})
        dhcp_cfg = router_data.get("dhcp_cfg", {})
        if "DNSServers" in dhcp_cfg:
            self._router_dhcp_dns_raw = dhcp_cfg.get("DNSServers", "")
        router_info = {
            "model": dev_info.get("modelName", "TP-Link Router"),
            "adapter": self.router.adapter_name,
            "capabilities": asdict(self.router.capabilities),
            "host": settings.router_host,
            "hardware": dev_info.get("hardwareVersion", ""),
            "firmware": dev_info.get("softwareVersion", ""),
            "uptime_sec": _to_int(dev_info.get("upTime")),
            "traffic_monitor_enabled": router_data.get("traffic_monitor_enabled", False),
        }

        diagnosis = self._diagnose(
            gw_rtt=gw_rtt,
            wan_rtt=wan_rtt,
            total_dl_bps=total_dl_bps,
            phy=phy,
            dsl=dsl_info,
            radios=radios_out,
            devices=devices_out,
        )

        # Record sample
        net_sample = {
            "ts": now,
            "total_dl_bps": round(total_dl_bps, 1),
            "total_ul_bps": round(total_ul_bps, 1),
            "gw_rtt_ms": gw_rtt,
            "wan_rtt_ms": wan_rtt,
            "rssi_dbm": phy.get("rssi_dbm"),
            "rx_rate_mbps": phy.get("rx_rate_mbps"),
            "tx_rate_mbps": phy.get("tx_rate_mbps"),
            "dsl_crc_errors": crc_total,
            "dsl_snr_down_db": dsl_info["snr_down_db"],
            "online_count": sum(1 for d in devices_out if d["is_online"]),
            "diagnosis_code": diagnosis["code"],
        }
        self.db.record_samples(net_sample, device_sample_rows)
        self._history_cache.append(net_sample)
        self._prev_ts = now

        # Sort online devices first by current speed descending + attach DNS health
        top_services = self.db.get_top_service_per_mac()
        dns_counts = self.db.get_recent_dns_summary_per_mac(minutes=60)
        for d in devices_out:
            d["top_service"] = top_services.get(d["mac"])
            if d["is_online"] and d.get("ip"):
                pair = (d["ip"], d["mac"])
                if pair not in self._rekeyed_ip_macs:
                    self.db.rekey_ip_to_mac(d["ip"], d["mac"])
                    self._rekeyed_ip_macs.add(pair)
            counts = dns_counts.get(d["mac"], {"total": 0, "real": 0})
            d["dns_queries_1h"] = counts["total"]
            d["dns_real_1h"] = counts["real"]
            sess_bytes = (d.get("session_dl_bytes") or 0) + (d.get("session_ul_bytes") or 0)
            cur_bps = (d.get("dl_bps") or 0) + (d.get("ul_bps") or 0)
            if d.get("is_this_pc"):
                d["dns_state"] = "active" if counts["real"] > 0 else "this_pc"
                d["dns_hint"] = (
                    f"This PC - DNS monitored ({counts['total']} queries / 1h) + live TCP processes"
                    if counts["real"] > 0
                    else "This PC - live TCP processes tracked locally (adapter uses external DNS)"
                )
            elif counts["real"] >= 3:
                d["dns_state"] = "active"
                d["dns_hint"] = f"DNS monitored ({counts['total']} queries / 1h)"
            elif d["is_online"] and (sess_bytes > 3_000_000 or cur_bps > 50_000):
                d["dns_state"] = "bypassed"
                d["dns_hint"] = (
                    "Traffic active with almost no DNS hits - likely Private DNS / DoH, "
                    "iCloud Private Relay, or an old DHCP lease. Reconnect Wi-Fi or turn off Private DNS."
                )
            elif counts["total"] > 0:
                d["dns_state"] = "active"
                d["dns_hint"] = f"DNS active ({counts['total']} queries / 1h)"
            else:
                d["dns_state"] = "idle"
                d["dns_hint"] = "No recent DNS queries"

            # Presence transition tracking (online / offline / band_change)
            mac = d["mac"]
            is_on = bool(d["is_online"])
            band = d.get("band") or ""
            prev_pres = self._dev_prev_presence.get(mac)
            if prev_pres is None:
                if is_on and not self.db.has_recent_presence(mac, hours=24):
                    self.db.record_presence_event(now, mac, "online", band=band, ip=d.get("ip", ""))
            else:
                was_on, prev_band = prev_pres
                if not was_on and is_on:
                    self.db.record_presence_event(now, mac, "online", band=band, ip=d.get("ip", ""))
                elif was_on and not is_on:
                    self.db.record_presence_event(now, mac, "offline", band=prev_band, ip=d.get("ip", ""))
                elif was_on and is_on and prev_band and band and prev_band != band:
                    self.db.record_presence_event(now, mac, "band_change", band=band, ip=d.get("ip", ""))
            self._dev_prev_presence[mac] = (is_on, band)

            # Live "Now Doing" activity inference (rolling 30s rate window + recent DNS)
            win = self._dev_rate_window.setdefault(mac, deque(maxlen=15))
            if is_on:
                win.append((float(d["dl_bps"]), float(d["ul_bps"]), float(d["dl_pps"] + d["ul_pps"])))
                avg_dl = sum(x[0] for x in win) / len(win)
                peak_dl = max(x[0] for x in win)
                avg_ul = sum(x[1] for x in win) / len(win)
                peak_ul = max(x[1] for x in win)
                avg_pps = sum(x[2] for x in win) / len(win)
            else:
                win.clear()
                avg_dl = peak_dl = avg_ul = peak_ul = avg_pps = 0.0

            recent_qs = list(reversed(self._dev_recent_queries.get(mac, ())))
            act = infer_device_activity(
                is_online=is_on,
                avg_dl_bps=avg_dl,
                peak_dl_bps=peak_dl,
                avg_ul_bps=avg_ul,
                peak_ul_bps=peak_ul,
                avg_pps=avg_pps,
                recent_queries=recent_qs,
                now=now,
                prev_activity=self._dev_activity.get(mac),
                has_bandwidth=bool(self.router.capabilities.per_device_bandwidth or d.get("is_this_pc")),
            )
            self._dev_activity[mac] = act
            d["activity"] = act

        if self._breakdown_poll_counter % 10 == 0 or not self._household_breakdown:
            self._household_breakdown = compute_category_breakdown(self.db.get_household_domains(hours=24))
        self._breakdown_poll_counter += 1

        # Per-device, per-website live rate & daily byte attribution
        if self._local_conns_poll_counter % 3 == 0:
            try:
                self._local_conns_cache = self.connections_tracker.snapshot(limit=40)
            except Exception:
                pass
        self._local_conns_poll_counter += 1

        today_str = datetime.fromtimestamp(now).strftime("%Y-%m-%d")
        site_usage_rows: list[tuple[str, str, str, str, str, float, float, float, float]] = []
        for d in devices_out:
            mac = d["mac"]
            if not d["is_online"]:
                self._dev_site_rates[mac] = {}
                continue
            d_dl_b, d_ul_b = tick_bytes_by_mac.get(mac, (0.0, 0.0))
            recent_qs = list(reversed(self._dev_recent_queries.get(mac, ())))
            shares = attribute_device_traffic(
                d_dl_bytes=d_dl_b,
                d_ul_bytes=d_ul_b,
                dl_bps=float(d["dl_bps"]),
                ul_bps=float(d["ul_bps"]),
                dt=dt,
                recent_queries=recent_qs,
                activity=d.get("activity"),
                now=now,
                local_connections=self._local_conns_cache if d.get("is_this_pc") else None,
            )
            self._dev_site_rates[mac] = {item["site"]: item for item in shares}
            sess_map = self._dev_site_session.setdefault(mac, {})
            for item in shares:
                site = item["site"]
                s_dl = float(item["dl_bytes"])
                s_ul = float(item["ul_bytes"])
                s_sec = float(item["active_sec"])
                sess_entry = sess_map.get(site)
                if sess_entry is None:
                    sess_map[site] = {
                        "site": site,
                        "service": item["service"],
                        "category": item["category"],
                        "dl_bytes": s_dl,
                        "ul_bytes": s_ul,
                        "active_sec": s_sec,
                        "last_seen": now,
                    }
                else:
                    sess_entry["service"] = item["service"]
                    sess_entry["category"] = item["category"]
                    sess_entry["dl_bytes"] += s_dl
                    sess_entry["ul_bytes"] += s_ul
                    sess_entry["active_sec"] += s_sec
                    sess_entry["last_seen"] = now
                if s_dl + s_ul > 0.0:
                    site_usage_rows.append((
                        mac, site, item["service"], item["category"], today_str,
                        s_dl, s_ul, s_sec, now,
                    ))

        self.db.record_site_usage_batch(site_usage_rows)

        devices_out.sort(key=lambda d: (not d["is_online"], -(d["dl_bps"] + d["ul_bps"]), d["display_name"].lower()))
        online_devs = [d for d in devices_out if d["is_online"]]
        top_dev = online_devs[0] if online_devs else None

        gw_jitter = round(statistics.pstdev(self._gw_rtt_window), 1) if len(self._gw_rtt_window) >= 3 else 0.0
        wan_jitter = round(statistics.pstdev(self._wan_rtt_window), 1) if len(self._wan_rtt_window) >= 3 else 0.0

        self._sync_dns_blocked_ips()
        if self.router.capabilities.access_control and (now - self._last_ban_poll >= 15.0):
            self._last_ban_poll = now
            try:
                self._router_banned = {b["mac"]: b for b in self.router.get_banned_devices()}
            except Exception:
                pass

        dns_st = self.dns_server.status()
        dns_st["upstreams"] = list(self.dns_server.upstreams)
        dns_st["router_dhcp_dns"] = self._dhcp_dns_info()

        return {
            "status": "ok",
            "timestamp": now,
            "paused": self._paused,
            "devices": devices_out,
            "dns_status": dns_st,
            "access_control": {
                "router_ban_supported": self.router.capabilities.access_control,
                "native_kick_supported": self.router.capabilities.native_kick,
                "dns_block_supported": True,
                "router_banned": list(self._router_banned.values()),
                "dns_blocked": list(self._dns_blocked.values()),
            },
            "summary": {
                "online_count": len(online_devs),
                "total_known": len(devices_out),
                "count_24g": sum(1 for d in online_devs if d["band"] == "2.4GHz"),
                "count_5g": sum(1 for d in online_devs if d["band"] == "5GHz"),
                "count_wired": sum(1 for d in online_devs if d["band"] == "LAN"),
                "total_dl_bps": round(total_dl_bps, 1),
                "total_ul_bps": round(total_ul_bps, 1),
                "gw_rtt_ms": gw_rtt,
                "wan_rtt_ms": wan_rtt,
                "gw_jitter_ms": gw_jitter,
                "wan_jitter_ms": wan_jitter,
                "top_device": top_dev,
            },
            "diagnosis": diagnosis,
            "radios": radios_out,
            "dsl": dsl_info,
            "wan": wan_info,
            "wifi_phy": phy,
            "interfaces": interfaces_out,
            "router_info": router_info,
            "activity_breakdown": self._household_breakdown,
            "history": list(self._history_cache),
        }

    def _diagnose(
        self,
        *,
        gw_rtt: float | None,
        wan_rtt: float | None,
        total_dl_bps: float,
        phy: dict[str, Any],
        dsl: dict[str, Any],
        radios: list[dict[str, Any]],
        devices: list[dict[str, Any]],
    ) -> dict[str, Any]:
        recs: list[str] = []
        has_5g_up = any(r.get("band") == "5GHz" and r.get("status") == "Up" for r in radios)
        on_24g = (phy.get("band") or "").startswith("2.4")
        if has_5g_up and on_24g:
            ssid_5g = next((r["ssid"] for r in radios if r.get("band") == "5GHz"), "your 5 GHz Wi-Fi")
            recs.append(f"Your router's 5 GHz 802.11ac radio ({ssid_5g}) is active, while this laptop is on 2.4 GHz 802.11n. Switching to {ssid_5g} avoids 2.4 GHz congestion.")

        gw_med = statistics.median(self._gw_rtt_window) if self._gw_rtt_window else 0.0
        gw_jit = statistics.pstdev(self._gw_rtt_window) if len(self._gw_rtt_window) >= 3 else 0.0
        wan_med = statistics.median(self._wan_rtt_window) if self._wan_rtt_window else 0.0

        down_sync_bps = dsl.get("down_sync_kbps", 0) * 1000.0
        snr_down = dsl.get("snr_down_db", 99.0)
        crc_recent = dsl.get("crc_delta_recent", 0)

        online = [d for d in devices if d["is_online"]]
        top = max(online, key=lambda d: d["dl_bps"] + d["ul_bps"], default=None)
        top_mbps = ((top["dl_bps"] + top["ul_bps"]) / 1_000_000.0) if top else 0.0

        # 1. Bandwidth saturation (requires DSL sync)
        if self.router.capabilities.dsl_stats and down_sync_bps > 0 and total_dl_bps > 0.70 * down_sync_bps:
            who = f"{top['display_name']} ({top_mbps:.1f} Mbps)" if top else "a device"
            return {
                "code": "saturation",
                "severity": "danger",
                "title": f"Bandwidth Saturation Detected - {who}",
                "detail": f"Total download ({total_dl_bps/1e6:.1f} Mbps) is consuming >70% of your VDSL2 sync ({down_sync_bps/1e6:.1f} Mbps), causing bufferbloat.",
                "recommendations": recs,
            }

        # 2. VDSL2 line / ISP instability (or general WAN spike in Universal Mode)
        if self.router.capabilities.dsl_stats:
            if (wan_rtt is None and gw_rtt is not None) or (gw_med < 6.0 and wan_med > 45.0) or crc_recent > 15 or (0 < snr_down < 6.5):
                return {
                    "code": "vdsl_issue",
                    "severity": "warn",
                    "title": "ISP / VDSL2 Line Fluctuation",
                    "detail": f"Gateway ping is {gw_med:.1f} ms, but VDSL2 SNR is {snr_down:.1f} dB (recent CRC errors: {crc_recent}, 1.1.1.1 RTT: {wan_rtt or 'timeout'} ms).",
                    "recommendations": recs,
                }
        else:
            if (wan_rtt is None and gw_rtt is not None) or (gw_med < 6.0 and wan_med > 60.0):
                return {
                    "code": "wan_issue",
                    "severity": "warn",
                    "title": "Internet / ISP Latency Spike",
                    "detail": f"Gateway ping is {gw_med:.1f} ms, while 1.1.1.1 RTT is {wan_rtt or 'timeout'} ms.",
                    "recommendations": recs,
                }

        # 3. Local Wi-Fi / 2.4 GHz congestion
        rssi = phy.get("rssi_dbm") or -50
        rx_rate = phy.get("rx_rate_mbps") or 100.0
        if gw_rtt is None or gw_med > 12.0 or gw_jit > 6.0 or rssi < -72 or rx_rate < 45.0:
            return {
                "code": "wifi_congestion",
                "severity": "warn",
                "title": "Local Wi-Fi Link Instability",
                "detail": f"Gateway latency/jitter ({gw_med:.1f} ms +/- {gw_jit:.1f} ms) or PHY link ({rx_rate:.0f} Mbps @ {rssi} dBm) is fluctuating.",
                "recommendations": recs,
            }

        # 4. Healthy
        dsl_part = f" · VDSL2 SNR {snr_down:.1f} dB" if self.router.capabilities.dsl_stats else ""
        return {
            "code": "healthy",
            "severity": "ok",
            "title": "Connection Healthy",
            "detail": f"Gateway {gw_med:.1f} ms · Internet {wan_med:.1f} ms{dsl_part} · {len(online)} active devices.",
            "recommendations": recs,
        }
