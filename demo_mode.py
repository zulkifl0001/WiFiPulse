"""Simulated live network monitor for --demo mode and UI Demo preview."""

from __future__ import annotations

import asyncio
import csv
import io
import math
import random
import time
from collections import deque
from datetime import datetime, timezone
from typing import Any, Callable

from activity import (
    attribute_device_traffic,
    collapse_clean_visits,
    compute_category_breakdown,
    infer_device_activity,
)
from dns_filter import (
    APP_BLOCK_CATALOG,
    APP_CATALOG_BY_ID,
    classify_ad_network,
    classify_tracker_domain,
    compute_privacy_grade,
    normalize_domain,
)
from qr_svg import make_qr_svg, wifi_qr_payload


_DEMO_SEED_DEVICES: list[dict[str, Any]] = [
    {
        "mac": "02:1A:2B:00:00:01",
        "ip": "192.168.1.101",
        "hostname": "Work-Laptop",
        "nickname": "Work Laptop",
        "vendor": "Intel",
        "is_private_mac": False,
        "is_this_pc": True,
        "conn_type": "Wi-Fi",
        "band": "5GHz",
        "is_online": True,
        "base_dl_mbps": 1.4,
        "base_ul_mbps": 0.35,
        "session_dl_bytes": 412_000_000,
        "session_ul_bytes": 68_400_000,
        "router_assoc_dl_pkts": 318_420,
        "router_assoc_ul_pkts": 142_800,
        "accuracy": "exact",
        "top_service": "GitHub",
        "dns_state": "active",
        "dns_queries_1h": 84,
        "dns_real_1h": 62,
        "dns_hint": "This PC - DNS monitored (84 queries / 1h) + live TCP processes",
        "domains": [
            ("github.com", "GitHub", 28),
            ("api.github.com", "GitHub", 19),
            ("chatgpt.com", "AI / LLMs", 15),
            ("docs.python.org", "python.org", 9),
        ],
    },
    {
        "mac": "02:1A:2B:00:00:02",
        "ip": "192.168.1.102",
        "hostname": "Living-Room-TV",
        "nickname": "Living Room TV",
        "vendor": "Samsung",
        "is_private_mac": False,
        "is_this_pc": False,
        "conn_type": "Wi-Fi",
        "band": "5GHz",
        "is_online": True,
        "base_dl_mbps": 14.2,
        "base_ul_mbps": 0.45,
        "session_dl_bytes": 2_840_000_000,
        "session_ul_bytes": 54_200_000,
        "router_assoc_dl_pkts": 2_140_550,
        "router_assoc_ul_pkts": 310_120,
        "accuracy": "radio-pkts",
        "top_service": "Netflix",
        "dns_state": "active",
        "dns_queries_1h": 42,
        "dns_real_1h": 34,
        "dns_hint": "DNS monitored (42 queries / 1h)",
        "domains": [
            ("ipv4-c012-ist001-ix.1.oca.nflxvideo.net", "Netflix", 24),
            ("api-global.netflix.com", "Netflix", 11),
            ("youtubei.googleapis.com", "YouTube", 7),
        ],
    },
    {
        "mac": "02:1A:2B:00:00:03",
        "ip": "192.168.1.103",
        "hostname": "Gaming-PC",
        "nickname": "Gaming PC",
        "vendor": "Realtek / PC",
        "is_private_mac": False,
        "is_this_pc": False,
        "conn_type": "Wired",
        "band": "LAN",
        "is_online": True,
        "base_dl_mbps": 4.8,
        "base_ul_mbps": 1.1,
        "session_dl_bytes": 1_190_000_000,
        "session_ul_bytes": 182_000_000,
        "router_assoc_dl_pkts": 0,
        "router_assoc_ul_pkts": 0,
        "accuracy": "router-stat",
        "top_service": "Steam",
        "dns_state": "active",
        "dns_queries_1h": 53,
        "dns_real_1h": 41,
        "dns_hint": "DNS monitored (53 queries / 1h)",
        "domains": [
            ("store.steampowered.com", "Steam", 18),
            ("gateway.discord.gg", "Discord", 14),
            ("twitch.tv", "Twitch", 9),
        ],
    },
    {
        "mac": "02:1A:2B:00:00:04",
        "ip": "192.168.1.104",
        "hostname": "Pixel-9",
        "nickname": None,
        "vendor": "Google",
        "is_private_mac": False,
        "is_this_pc": False,
        "conn_type": "Wi-Fi",
        "band": "5GHz",
        "is_online": True,
        "base_dl_mbps": 2.1,
        "base_ul_mbps": 0.3,
        "session_dl_bytes": 195_000_000,
        "session_ul_bytes": 28_500_000,
        "router_assoc_dl_pkts": 164_200,
        "router_assoc_ul_pkts": 82_110,
        "accuracy": "radio-pkts",
        "top_service": "Reddit",
        "dns_state": "active",
        "dns_queries_1h": 67,
        "dns_real_1h": 55,
        "dns_hint": "DNS monitored (67 queries / 1h)",
        "domains": [
            ("www.reddit.com", "Reddit", 23),
            ("i.redd.it", "Reddit", 18),
            ("graph.instagram.com", "Instagram", 14),
            ("web.whatsapp.com", "WhatsApp", 12),
        ],
    },
    {
        "mac": "02:1A:2B:00:00:05",
        "ip": "192.168.1.105",
        "hostname": "Kitchen-iPad",
        "nickname": None,
        "vendor": "Apple",
        "is_private_mac": False,
        "is_this_pc": False,
        "conn_type": "Wi-Fi",
        "band": "2.4GHz",
        "is_online": True,
        "base_dl_mbps": 0.65,
        "base_ul_mbps": 0.09,
        "session_dl_bytes": 62_400_000,
        "session_ul_bytes": 8_200_000,
        "router_assoc_dl_pkts": 58_410,
        "router_assoc_ul_pkts": 24_900,
        "accuracy": "radio-pkts",
        "top_service": "Spotify",
        "dns_state": "active",
        "dns_queries_1h": 29,
        "dns_real_1h": 24,
        "dns_hint": "DNS monitored (29 queries / 1h)",
        "domains": [
            ("audio-ak-spotify-com.akamaized.net", "Spotify", 16),
            ("api.spotify.com", "Spotify", 8),
        ],
    },
    {
        "mac": "02:1A:2B:00:00:06",
        "ip": "192.168.1.106",
        "hostname": "Guest-iPhone",
        "nickname": None,
        "vendor": "Private MAC (Randomized)",
        "is_private_mac": True,
        "is_this_pc": False,
        "conn_type": "Wi-Fi",
        "band": "2.4GHz",
        "is_online": True,
        "base_dl_mbps": 0.4,
        "base_ul_mbps": 0.06,
        "session_dl_bytes": 24_800_000,
        "session_ul_bytes": 4_100_000,
        "router_assoc_dl_pkts": 22_340,
        "router_assoc_ul_pkts": 9_850,
        "accuracy": "radio-pkts",
        "top_service": None,
        "dns_state": "bypassed",
        "dns_queries_1h": 1,
        "dns_real_1h": 0,
        "dns_hint": "Traffic active with almost no DNS hits - likely Private DNS / DoH, iCloud Private Relay, or an old DHCP lease.",
        "domains": [],
    },
    {
        "mac": "02:1A:2B:00:00:07",
        "ip": "192.168.1.107",
        "hostname": "Guest-Tablet",
        "nickname": None,
        "vendor": "Lenovo",
        "is_private_mac": False,
        "is_this_pc": False,
        "conn_type": "Wi-Fi",
        "band": "2.4GHz",
        "is_online": False,
        "base_dl_mbps": 0.0,
        "base_ul_mbps": 0.0,
        "session_dl_bytes": 18_500_000,
        "session_ul_bytes": 2_400_000,
        "router_assoc_dl_pkts": 19_100,
        "router_assoc_ul_pkts": 7_420,
        "accuracy": "offline",
        "top_service": "YouTube",
        "dns_state": "idle",
        "dns_queries_1h": 0,
        "dns_real_1h": 0,
        "dns_hint": "No recent DNS queries",
        "domains": [("youtube.com", "YouTube", 6)],
    },
]


class DemoMonitor:
    """In-memory simulated monitor matching NetworkMonitor's API for --demo and live preview."""

    def __init__(self, poll_interval: float = 2.0) -> None:
        self.poll_interval = poll_interval
        self._paused = False
        self._task: asyncio.Task[None] | None = None
        self._subscribers: set[asyncio.Queue[dict[str, Any]]] = set()
        self._on_pause_change: list[Callable[[bool], None]] = []
        self._start_ts = time.time() - 4820.0
        self._tick = 0
        self._rng = random.Random(42)
        self._dns_mode = "fallback"
        self._traffic_monitor_enabled = True
        self._dns_blocked: dict[str, dict[str, Any]] = {}
        self._bandwidth_caps: dict[str, dict[str, Any]] = {}
        self._local_domains: list[dict[str, Any]] = [
            {"hostname": "pulse.home", "ip": "192.168.1.101", "label": "WiFi Pulse Dashboard", "created_at": time.time()},
            {"hostname": "router.home", "ip": "192.168.1.1", "label": "Router Admin", "created_at": time.time()},
        ]
        self._guest_wifi: dict[str, Any] = {
            "supported": True,
            "enabled": False,
            "ssid": "HomeNet_Guest",
            "ssid_5g": "HomeNet_Guest_5G",
            "has_password": True,
            "password": "guestpass123",
            "isolate_clients": True,
            "allow_lan": False,
            "tc_enabled": True,
            "down_kbps": 10000,
            "up_kbps": 2000,
            "expires_at": None,
        }
        self._router_banned: dict[str, dict[str, Any]] = {}
        self._kicking_until: dict[str, float] = {}
        self._adblock_enabled = False
        self._global_block: set[str] = set()
        self._global_allow: set[str] = set()
        self._device_rules: dict[str, dict[str, Any]] = {}

        self._devices: dict[str, dict[str, Any]] = {}
        self._device_history: dict[str, deque[dict[str, Any]]] = {}
        self._history: deque[dict[str, Any]] = deque(maxlen=450)
        self._visits: list[dict[str, Any]] = []
        self._blocked_ads: list[dict[str, Any]] = []

        now = time.time()
        for idx, seed in enumerate(_DEMO_SEED_DEVICES):
            d = dict(seed)
            d["connected_since"] = now - (5200 - idx * 620)
            self._devices[d["mac"]] = d
            self._device_history[d["mac"]] = deque(maxlen=300)

        demo_ads_seed = [
            (now - 90, "02:1A:2B:00:00:01", "192.168.1.101", "Work Laptop", "pagead2.googlesyndication.com", "youtube.com", "YouTube"),
            (now - 240, "02:1A:2B:00:00:02", "192.168.1.102", "Living Room TV", "samsungads.com", "youtube.com", "YouTube"),
            (now - 410, "02:1A:2B:00:00:01", "192.168.1.101", "Work Laptop", "ad.doubleclick.net", "reddit.com", "Reddit"),
            (now - 720, "02:1A:2B:00:00:03", "192.168.1.103", "Gaming PC", "googleadservices.com", "steampowered.com", "Steam"),
            (now - 1180, "02:1A:2B:00:00:02", "192.168.1.102", "Living Room TV", "logs.netflix.com", "netflix.com", "Netflix"),
            (now - 2300, "02:1A:2B:00:00:01", "192.168.1.101", "Work Laptop", "taboola.com", "cnn.com", "cnn.com"),
            (now - 5400, "02:1A:2B:00:00:03", "192.168.1.103", "Gaming PC", "analytics.tiktok.com", "tiktok.com", "TikTok"),
            (now - 92000, "02:1A:2B:00:00:02", "192.168.1.102", "Living Room TV", "app-measurement.com", "", "Background / Idle"),
            (now - 108000, "02:1A:2B:00:00:01", "192.168.1.101", "Work Laptop", "pixel.facebook.com", "instagram.com", "Instagram"),
        ]
        for idx, (ats, amac, aip, aname, adom, csite, csvc) in enumerate(demo_ads_seed):
            self._blocked_ads.append({
                "id": len(demo_ads_seed) - idx,
                "ts": ats,
                "mac": amac,
                "client_ip": aip,
                "device_name": aname,
                "ad_domain": adom,
                "ad_network": classify_ad_network(adom),
                "blocked_reason": "Blocked (Ad)",
                "context_site": csite,
                "context_service": csvc,
                "qtype": 1,
            })

        # Seed 90 historical points (3 minutes)
        for i in range(90, 0, -1):
            ts = now - (i * 2.0)
            self._advance_tick(ts)

        self._latest_state = self._build_state(now)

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

    def _advance_tick(self, ts: float) -> tuple[float, float]:
        self._tick += 1
        phase = self._tick * 0.28
        total_dl = 0.0
        total_ul = 0.0

        for idx, dev in enumerate(self._devices.values()):
            if not dev["is_online"]:
                dl_bps = 0.0
                ul_bps = 0.0
            else:
                wave = 0.65 + 0.35 * math.sin(phase + idx * 1.1) + self._rng.uniform(-0.12, 0.16)
                wave = max(0.15, wave)
                dl_bps = dev["base_dl_mbps"] * 1_000_000.0 * wave
                ul_bps = dev["base_ul_mbps"] * 1_000_000.0 * max(0.2, wave * 0.9)
                d_dl_bytes = (dl_bps / 8.0) * 2.0
                d_ul_bytes = (ul_bps / 8.0) * 2.0
                dev["session_dl_bytes"] += d_dl_bytes
                dev["session_ul_bytes"] += d_ul_bytes
                if dev["conn_type"] == "Wi-Fi":
                    dev["router_assoc_dl_pkts"] += int(d_dl_bytes / 980)
                    dev["router_assoc_ul_pkts"] += int(d_ul_bytes / 420)
            dev["_dl_bps"] = round(dl_bps, 1)
            dev["_ul_bps"] = round(ul_bps, 1)
            total_dl += dl_bps
            total_ul += ul_bps
            self._device_history[dev["mac"]].append({
                "ts": ts,
                "dl_bps": round(dl_bps, 1),
                "ul_bps": round(ul_bps, 1),
            })

        gw_rtt = round(1.8 + 0.5 * abs(math.sin(phase * 0.7)) + self._rng.uniform(0.0, 0.6), 1)
        wan_rtt = round(15.4 + 2.2 * abs(math.sin(phase * 0.45)) + self._rng.uniform(-0.8, 1.8), 1)
        self._history.append({
            "ts": ts,
            "total_dl_bps": round(total_dl, 1),
            "total_ul_bps": round(total_ul, 1),
            "gw_rtt_ms": gw_rtt,
            "wan_rtt_ms": wan_rtt,
            "rssi_dbm": -52,
            "rx_rate_mbps": 866.7,
            "tx_rate_mbps": 866.7,
            "dsl_crc_errors": 14,
            "dsl_snr_down_db": 11.4,
            "online_count": sum(1 for d in self._devices.values() if d["is_online"]),
            "diagnosis_code": "healthy",
        })

        # Periodically append a realistic DNS visit
        if self._tick % 2 == 0 or not self._visits:
            active_dns = [d for d in self._devices.values() if d["is_online"] and d["domains"]]
            if active_dns:
                pick = active_dns[(self._tick // 2) % len(active_dns)]
                dom, svc, _ = pick["domains"][self._tick % len(pick["domains"])]
                self._visits.insert(0, {
                    "ts": ts,
                    "mac": pick["mac"],
                    "client_ip": pick["ip"],
                    "device_name": pick.get("nickname") or pick["hostname"],
                    "domain": dom,
                    "service": svc,
                    "qtype": 1,
                })
                if len(self._visits) > 250:
                    self._visits.pop()
        if self._adblock_enabled and self._tick % 5 == 0:
            ad_samples = [
                ("02:1A:2B:00:00:01", "192.168.1.101", "Work Laptop", "pagead2.googlesyndication.com", "youtube.com", "YouTube"),
                ("02:1A:2B:00:00:02", "192.168.1.102", "Living Room TV", "samsungads.com", "youtube.com", "YouTube"),
                ("02:1A:2B:00:00:03", "192.168.1.103", "Gaming PC", "googleadservices.com", "reddit.com", "Reddit"),
            ]
            amac, aip, aname, adom, csite, csvc = ad_samples[(self._tick // 5) % len(ad_samples)]
            self._blocked_ads.insert(0, {
                "id": len(self._blocked_ads) + 1,
                "ts": ts,
                "mac": amac,
                "client_ip": aip,
                "device_name": aname,
                "ad_domain": adom,
                "ad_network": classify_ad_network(adom),
                "blocked_reason": "Blocked (Ad)",
                "context_site": csite,
                "context_service": csvc,
                "qtype": 1,
            })
            if len(self._blocked_ads) > 500:
                self._blocked_ads.pop()

        return total_dl, total_ul

    def _build_state(self, now: float) -> dict[str, Any]:
        devices_out: list[dict[str, Any]] = []
        total_dl = 0.0
        total_ul = 0.0

        for d in self._devices.values():
            dl_bps = d.get("_dl_bps", 0.0) if d["is_online"] else 0.0
            ul_bps = d.get("_ul_bps", 0.0) if d["is_online"] else 0.0
            total_dl += dl_bps
            total_ul += ul_bps
            recent_qs = [
                {"ts": now - 12.0, "domain": dom, "service": svc}
                for dom, svc, _cnt in d.get("domains", [])[:2]
            ]
            act = infer_device_activity(
                is_online=bool(d["is_online"]),
                avg_dl_bps=dl_bps,
                peak_dl_bps=dl_bps * 1.15,
                avg_ul_bps=ul_bps,
                peak_ul_bps=ul_bps * 1.15,
                avg_pps=round((dl_bps / 8200.0) + (ul_bps / 4200.0), 1),
                recent_queries=recent_qs,
                now=now,
                prev_activity=d.get("_activity"),
            )
            d["_activity"] = act
            devices_out.append({
                "mac": d["mac"],
                "ip": d["ip"],
                "hostname": d["hostname"],
                "nickname": d["nickname"],
                "display_name": d["nickname"] or d["hostname"] or d["mac"],
                "vendor": d["vendor"],
                "is_private_mac": d["is_private_mac"],
                "is_this_pc": d["is_this_pc"],
                "conn_type": d["conn_type"],
                "band": d["band"],
                "is_online": d["is_online"],
                "connected_since": d["connected_since"],
                "connected_duration_sec": max(0, int(now - d["connected_since"])) if d["is_online"] else 0,
                "dl_bps": dl_bps,
                "ul_bps": ul_bps,
                "dl_pps": round(dl_bps / 8200.0, 1) if dl_bps else 0.0,
                "ul_pps": round(ul_bps / 4200.0, 1) if ul_bps else 0.0,
                "session_dl_bytes": round(d["session_dl_bytes"]),
                "session_ul_bytes": round(d["session_ul_bytes"]),
                "total_dl_bytes": round(d["session_dl_bytes"] * 2.4),
                "total_ul_bytes": round(d["session_ul_bytes"] * 2.4),
                "router_assoc_dl_pkts": d["router_assoc_dl_pkts"],
                "router_assoc_ul_pkts": d["router_assoc_ul_pkts"],
                "accuracy": d["accuracy"],
                "top_service": d["top_service"],
                "dns_queries_1h": d["dns_queries_1h"],
                "dns_real_1h": d["dns_real_1h"],
                "dns_state": d["dns_state"],
                "dns_hint": d["dns_hint"],
                "activity": act,
                "dns_blocked": d["mac"] in self._dns_blocked,
                "router_banned": d["mac"] in self._router_banned,
                "is_kicking": self._kicking_until.get(d["mac"], 0.0) > now,
                "bandwidth_cap": self._bandwidth_caps.get(d["mac"]),
                "filter_rules": self._device_rule_summary(d["mac"]),
            })

        devices_out.sort(key=lambda x: (not x["is_online"], -(x["dl_bps"] + x["ul_bps"]), x["display_name"].lower()))
        online_devs = [x for x in devices_out if x["is_online"]]
        top_dev = online_devs[0] if online_devs else None
        last_sample = self._history[-1]

        sec_dns = "" if self._dns_mode == "strict" else "192.168.1.1"
        raw_dns = "192.168.1.101" if self._dns_mode == "strict" else (
            "192.168.1.101,192.168.1.1" if self._dns_mode == "fallback" else "8.8.8.8,1.1.1.1"
        )

        return {
            "status": "ok",
            "demo_mode": True,
            "timestamp": now,
            "paused": self._paused,
            "devices": devices_out,
            "dns_shield": self.get_dns_shield_state(),
            "bandwidth_control": {
                "supported": True,
                "enabled": bool(self._bandwidth_caps),
                "down_total_kbps": 79999,
                "up_total_kbps": 19999,
                "capped_devices": list(self._bandwidth_caps.values()),
            },
            "lan_access": {
                "enabled": False,
                "has_pin": False,
                "url": "http://192.168.1.101:8765",
            },
            "guest_wifi": {
                "supported": True,
                "enabled": bool(self._guest_wifi["enabled"]),
                "ssid": self._guest_wifi["ssid"],
                "expires_at": self._guest_wifi["expires_at"],
            },
            "dns_status": {
                "running": True,
                "tcp_running": True,
                "bind_ip": "192.168.1.101",
                "port": 53,
                "total_queries": 1420 + self._tick * 3,
                "canary_blocks": 18,
                "blocked_queries": len(self._dns_blocked) * 4,
                "blocked_ip_count": len(self._dns_blocked),
                "lan_client_count": 5,
                "lan_clients": ["192.168.1.101", "192.168.1.102", "192.168.1.103", "192.168.1.104", "192.168.1.105"],
                "cached_ips": 312,
                "error": None,
                "tcp_error": None,
                "upstreams": ["8.8.8.8", "1.1.1.1"],
                "router_dhcp_dns": {
                    "raw": raw_dns,
                    "primary": "192.168.1.101" if self._dns_mode != "default" else "8.8.8.8",
                    "secondary": sec_dns if self._dns_mode != "default" else "1.1.1.1",
                    "pointing_to_this_pc": self._dns_mode != "default",
                    "secondary_is_public_doh": False,
                    "mode": self._dns_mode,
                },
            },
            "access_control": {
                "router_ban_supported": True,
                "native_kick_supported": False,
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
                "total_dl_bps": round(total_dl, 1),
                "total_ul_bps": round(total_ul, 1),
                "gw_rtt_ms": last_sample["gw_rtt_ms"],
                "wan_rtt_ms": last_sample["wan_rtt_ms"],
                "gw_jitter_ms": 0.4,
                "wan_jitter_ms": 1.3,
                "top_device": top_dev,
            },
            "diagnosis": {
                "code": "healthy",
                "severity": "ok",
                "title": "Connection Healthy (Demo Mode)",
                "detail": f"Gateway {last_sample['gw_rtt_ms']} ms · Internet {last_sample['wan_rtt_ms']} ms · VDSL2 SNR 11.4 dB · {len(online_devs)} active devices.",
                "recommendations": [],
            },
            "radios": [
                {
                    "name": "wlan0",
                    "ssid": "HomeNet-2.4G",
                    "bssid": "02:1A:2B:AA:BB:01",
                    "band": "2.4GHz",
                    "channel": 6,
                    "bandwidth": "20M",
                    "standard": "n",
                    "status": "Up",
                    "clients": 2,
                },
                {
                    "name": "wlan5",
                    "ssid": "HomeNet-5G",
                    "bssid": "02:1A:2B:AA:BB:02",
                    "band": "5GHz",
                    "channel": 48,
                    "bandwidth": "80M",
                    "standard": "ac",
                    "status": "Up",
                    "clients": 3,
                },
            ],
            "dsl": {
                "status": "Up",
                "modulation": "VDSL2",
                "down_sync_kbps": 79999,
                "up_sync_kbps": 19999,
                "down_max_kbps": 92400,
                "up_max_kbps": 24500,
                "snr_down_db": 11.4,
                "snr_up_db": 13.2,
                "atten_down_db": 12.6,
                "crc_errors": 14,
                "crc_delta_recent": 0,
                "fec_errors": 128,
                "errored_secs": 2,
                "uptime_sec": int(now - self._start_ts),
            },
            "wan": {
                "status": "Connected",
                "external_ip": "198.51.100.42",
                "uptime_sec": int(now - self._start_ts),
                "dns_servers": "198.51.100.1,198.51.100.2",
            },
            "wifi_phy": {
                "state": "connected",
                "ssid": "HomeNet-5G",
                "bssid": "02:1A:2B:AA:BB:02",
                "band": "5 GHz",
                "channel": 48,
                "radio_type": "802.11ac",
                "rx_rate_mbps": 866.7,
                "tx_rate_mbps": 866.7,
                "signal_pct": 92,
                "rssi_dbm": -52,
                "mac": "02:1A:2B:00:00:01",
            },
            "interfaces": [],
            "router_info": {
                "model": "Archer VR300 (Demo)",
                "adapter": "demo",
                "capabilities": {
                    "per_device_bandwidth": True,
                    "wifi_band_info": True,
                    "dsl_stats": True,
                    "traffic_monitor_toggle": True,
                    "dhcp_dns_control": True,
                    "radio_details": True,
                    "bandwidth_control": True,
                    "guest_wifi": True,
                },
                "host": "192.168.1.1",
                "hardware": "Demo Hardware v1",
                "firmware": "Demo Firmware 1.0",
                "uptime_sec": int(now - self._start_ts),
                "traffic_monitor_enabled": self._traffic_monitor_enabled,
            },
            "activity_breakdown": compute_category_breakdown([
                {"domain": dom, "service": svc, "hit_count": cnt}
                for dev in self._devices.values()
                for dom, svc, cnt in dev.get("domains", [])
            ]),
            "history": list(self._history),
        }

    def get_state(self) -> dict[str, Any]:
        return self._latest_state

    def tick_and_get_state(self) -> dict[str, Any]:
        now = time.time()
        if not self._paused:
            self._advance_tick(now)
        self._latest_state = self._build_state(now)
        return self._latest_state

    def get_device_history(self, mac: str, minutes: int = 30) -> list[dict[str, Any]]:
        clean_mac = mac.replace("-", ":").upper().strip()
        return list(self._device_history.get(clean_mac, []))

    def get_device_activity(self, mac: str) -> dict[str, Any]:
        clean_mac = mac.replace("-", ":").upper().strip()
        dev = self._devices.get(clean_mac)
        now = time.time()
        domains = [
            {
                "domain": dom,
                "service": svc,
                "hit_count": cnt,
                "first_seen": now - 3200,
                "last_seen": now - (idx * 35),
            }
            for idx, (dom, svc, cnt) in enumerate(dev["domains"] if dev else [])
        ]
        recent_visits = [v for v in self._visits if v["mac"] == clean_mac][:60]
        band = dev["band"] if dev else "2.4GHz"
        start = now - 86400.0
        if dev and not dev["is_online"]:
            segments = [
                {"start_ts": start, "end_ts": start + 14400, "state": "2.4GHz", "pct": 16.67},
                {"start_ts": start + 14400, "end_ts": now, "state": "offline", "pct": 83.33},
            ]
            presence_24h = {
                "window_start": start,
                "window_end": now,
                "online_pct": 16.7,
                "disconnects": 1,
                "band_switches": 0,
                "segments": segments,
            }
        else:
            segments = [
                {"start_ts": start, "end_ts": start + 21600, "state": "offline", "pct": 25.0},
                {"start_ts": start + 21600, "end_ts": start + 43200, "state": "2.4GHz" if band == "5GHz" else band, "pct": 25.0},
                {"start_ts": start + 43200, "end_ts": start + 46800, "state": "offline", "pct": 4.17},
                {"start_ts": start + 46800, "end_ts": now, "state": band, "pct": 45.83},
            ]
            presence_24h = {
                "window_start": start,
                "window_end": now,
                "online_pct": 70.8,
                "disconnects": 1,
                "band_switches": 1 if band == "5GHz" else 0,
                "segments": segments,
            }
        return {
            "mac": clean_mac,
            "is_this_pc": bool(dev and dev["is_this_pc"]),
            "dns_status": self._latest_state["dns_status"],
            "activity": dev.get("_activity") if dev else None,
            "category_breakdown": compute_category_breakdown(domains),
            "clean_visits": collapse_clean_visits(recent_visits)[:30],
            "presence_24h": presence_24h,
            "domains": domains,
            "recent_visits": recent_visits[:30],
            "connections": self.get_local_connections() if (dev and dev["is_this_pc"]) else [],
        }

    def get_device_site_usage(self, mac: str, range_key: str = "today") -> dict[str, Any]:
        clean_mac = mac.replace("-", ":").upper().strip()
        dev = self._devices.get(clean_mac)
        rk = (range_key or "today").strip().lower()
        if rk not in ("session", "today", "7d", "30d", "180d", "all"):
            rk = "today"
        if not dev:
            return {
                "mac": clean_mac,
                "range": rk,
                "total_dl_bytes": 0,
                "total_ul_bytes": 0,
                "total_bytes": 0,
                "current_dl_bps": 0.0,
                "current_ul_bps": 0.0,
                "sites": [],
            }

        now = time.time()
        scale = {"session": 1.0, "today": 1.8, "7d": 11.5, "30d": 42.0, "180d": 210.0, "all": 260.0}[rk]
        dl_bps = float(dev.get("_dl_bps", 0.0)) if dev["is_online"] else 0.0
        ul_bps = float(dev.get("_ul_bps", 0.0)) if dev["is_online"] else 0.0
        recent_qs = [
            {"ts": now - (10.0 + idx * 18.0), "domain": dom, "service": svc}
            for idx, (dom, svc, _cnt) in enumerate(dev.get("domains", []))
        ]
        sess_dl = float(dev.get("session_dl_bytes") or 0.0)
        sess_ul = float(dev.get("session_ul_bytes") or 0.0)
        shares = attribute_device_traffic(
            d_dl_bytes=sess_dl * scale,
            d_ul_bytes=sess_ul * scale,
            dl_bps=dl_bps,
            ul_bps=ul_bps,
            dt=3600.0 * scale,
            recent_queries=recent_qs,
            activity=dev.get("_activity"),
            now=now,
            local_connections=self.get_local_connections() if dev.get("is_this_pc") else None,
        )
        total_dl = sum(x["dl_bytes"] for x in shares)
        total_ul = sum(x["ul_bytes"] for x in shares)
        total_all = total_dl + total_ul
        sites = [
            {
                "site": x["site"],
                "service": x["service"],
                "category": x["category"],
                "dl_bytes": round(x["dl_bytes"]),
                "ul_bytes": round(x["ul_bytes"]),
                "total_bytes": round(x["dl_bytes"] + x["ul_bytes"]),
                "active_sec": round(x["active_sec"]),
                "last_seen": now,
                "current_dl_bps": round(x["dl_bps"], 1),
                "current_ul_bps": round(x["ul_bps"], 1),
                "is_active_now": (x["dl_bps"] + x["ul_bps"]) >= 5000.0,
                "pct": round(((x["dl_bytes"] + x["ul_bytes"]) / total_all) * 100.0, 1) if total_all > 0 else 0.0,
            }
            for x in shares
        ]
        return {
            "mac": clean_mac,
            "range": rk,
            "total_dl_bytes": round(total_dl),
            "total_ul_bytes": round(total_ul),
            "total_bytes": round(total_all),
            "current_dl_bps": round(dl_bps, 1),
            "current_ul_bps": round(ul_bps, 1),
            "sites": sites,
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
        q = search.strip().lower()
        source = collapse_clean_visits(self._visits, dedupe_window_sec=90.0) if clean_sites else self._visits
        rows = []
        for v in source:
            if clean_mac and v["mac"] != clean_mac:
                continue
            if q and q not in v["domain"].lower() and q not in v["service"].lower() and q not in v["client_ip"]:
                continue
            rows.append(v)
            if len(rows) >= limit:
                break
        return {"dns_status": self._latest_state["dns_status"], "visits": rows, "top_domains": []}

    def get_local_connections(self) -> list[dict[str, Any]]:
        return [
            {"process": "chrome.exe", "service": "GitHub", "host": "github.com", "remote_ip": "140.82.121.4", "port": 443, "state": "ESTABLISHED", "sockets": 3},
            {"process": "chrome.exe", "service": "AI / LLMs", "host": "chatgpt.com", "remote_ip": "104.18.32.47", "port": 443, "state": "ESTABLISHED", "sockets": 2},
            {"process": "Code.exe", "service": "Microsoft", "host": "vscode.dev", "remote_ip": "13.107.42.14", "port": 443, "state": "ESTABLISHED", "sockets": 2},
            {"process": "Spotify.exe", "service": "Spotify", "host": "ap-gew1.spotify.com", "remote_ip": "35.186.224.25", "port": 4070, "state": "ESTABLISHED", "sockets": 1},
        ]

    def update_nickname(self, mac: str, nickname: str | None) -> bool:
        clean_mac = mac.replace("-", ":").upper().strip()
        if clean_mac not in self._devices:
            return False
        self._devices[clean_mac]["nickname"] = nickname.strip() if nickname and nickname.strip() else None
        return True

    def reset_sessions(self) -> None:
        now = time.time()
        for dev in self._devices.values():
            if dev["is_online"]:
                dev["connected_since"] = now
            dev["session_dl_bytes"] = 0
            dev["session_ul_bytes"] = 0

    def set_router_lan_dns(self, mode: str | bool) -> dict[str, Any]:
        if isinstance(mode, bool):
            self._dns_mode = "fallback" if mode else "default"
        else:
            self._dns_mode = mode if mode in ("fallback", "strict", "default") else "default"
        self._latest_state = self._build_state(time.time())
        return {"ok": True, "reserved": True, "error": None, **self._latest_state["dns_status"]["router_dhcp_dns"]}

    def set_dns_block(self, mac: str, blocked: bool) -> dict[str, Any]:
        clean = mac.replace("-", ":").upper().strip()
        dev = self._devices.get(clean)
        if not dev:
            return {"ok": False, "error": "Device not found"}
        if dev.get("is_this_pc"):
            return {"ok": False, "error": "Cannot block or kick This PC"}
        name = dev.get("nickname") or dev.get("hostname") or clean
        if blocked:
            self._dns_blocked[clean] = {"mac": clean, "ip": dev.get("ip", ""), "display_name": name}
        else:
            self._dns_blocked.pop(clean, None)
        return {"ok": True, "mac": clean, "dns_blocked": blocked}

    def ban_device(self, mac: str) -> dict[str, Any]:
        clean = mac.replace("-", ":").upper().strip()
        dev = self._devices.get(clean)
        if not dev:
            return {"ok": False, "error": "Device not found"}
        if dev.get("is_this_pc"):
            return {"ok": False, "error": "Cannot block or kick This PC"}
        name = dev.get("nickname") or dev.get("hostname") or clean
        self._kicking_until.pop(clean, None)
        self._router_banned[clean] = {"mac": clean, "name": name}
        dev["is_online"] = False
        return {"ok": True, "mac": clean}

    def unban_device(self, mac: str) -> dict[str, Any]:
        clean = mac.replace("-", ":").upper().strip()
        self._kicking_until.pop(clean, None)
        self._router_banned.pop(clean, None)
        if clean in self._devices:
            self._devices[clean]["is_online"] = True
        return {"ok": True, "mac": clean}

    def kick_device(self, mac: str, duration_sec: int = 60) -> dict[str, Any]:
        clean = mac.replace("-", ":").upper().strip()
        dev = self._devices.get(clean)
        if not dev:
            return {"ok": False, "error": "Device not found"}
        if dev.get("is_this_pc"):
            return {"ok": False, "error": "Cannot block or kick This PC"}
        dur = max(1, min(300, int(duration_sec)))
        name = str(dev.get("nickname") or dev.get("hostname") or "Device")
        self._router_banned[clean] = {"mac": clean, "name": name}
        self._kicking_until[clean] = time.time() + dur
        try:
            asyncio.get_running_loop().call_later(
                dur,
                lambda: (self._kicking_until.pop(clean, None), self._router_banned.pop(clean, None)),
            )
        except RuntimeError:
            pass
        return {"ok": True, "mac": clean, "kicking_sec": dur}

    def kick_all_devices(self, duration_sec: int = 10) -> dict[str, Any]:
        dur = max(1, min(300, int(duration_sec)))
        now = time.time()
        macs: list[str] = []
        for clean, dev in list(self._devices.items()):
            if not dev.get("is_online") or dev.get("is_this_pc"):
                continue
            if clean in self._router_banned and self._kicking_until.get(clean, 0.0) <= now:
                continue
            name = str(dev.get("nickname") or dev.get("hostname") or "Device")
            self._router_banned[clean] = {"mac": clean, "name": name}
            self._kicking_until[clean] = now + dur
            macs.append(clean)
        if not macs:
            return {"ok": False, "error": "No other online devices to reconnect"}

        def _restore() -> None:
            for m in macs:
                self._kicking_until.pop(m, None)
                self._router_banned.pop(m, None)

        try:
            asyncio.get_running_loop().call_later(dur, _restore)
        except RuntimeError:
            pass
        return {"ok": True, "count": len(macs), "macs": macs, "kicking_sec": dur}

    def _device_rule_summary(self, mac: str) -> dict[str, Any]:
        clean = mac.replace("-", ":").upper().strip()
        r = self._device_rules.get(clean) or {}
        apps = list(r.get("blocked_apps") or [])
        doms = sorted(r.get("custom_domains") or ())
        blk_trk = bool(r.get("block_trackers"))
        return {
            "blocked_apps": apps,
            "custom_domains": doms,
            "adblock_bypass": bool(r.get("adblock_bypass")),
            "block_trackers": blk_trk,
            "rule_count": len(apps) + len(doms) + (1 if blk_trk else 0),
        }

    def get_dns_shield_state(self) -> dict[str, Any]:
        midnight = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0).timestamp()
        ads_today = sum(1 for r in self._blocked_ads if float(r.get("ts") or 0.0) >= midnight)
        return {
            "adblock_enabled": self._adblock_enabled,
            "list_source": "Built-in Starter List",
            "list_domain_count": 124,
            "list_updated_at": None,
            "ads_blocked_today": ads_today if self._adblock_enabled else 0,
            "ads_blocked_all_time": len(self._blocked_ads),
            "apps_blocked_today": sum(len(r.get("blocked_apps") or []) for r in self._device_rules.values()) * 3,
            "total_blocked_today": (ads_today if self._adblock_enabled else 0),
            "global_block": sorted(self._global_block),
            "global_allow": sorted(self._global_allow),
            "app_catalog": [{"id": a["id"], "label": a["label"], "category": a["category"]} for a in APP_BLOCK_CATALOG],
        }

    def _filter_blocked_ads(self, mac: str | None = None, search: str = "") -> list[dict[str, Any]]:
        clean_mac = mac.replace("-", ":").upper().strip() if mac and mac.strip() else ""
        q = (search or "").strip().lower()
        out: list[dict[str, Any]] = []
        for r in self._blocked_ads:
            if clean_mac and r["mac"] != clean_mac:
                continue
            if q:
                hay = f"{r['ad_domain']} {r['ad_network']} {r['context_site']} {r['context_service']} {r['client_ip']} {r['device_name']}".lower()
                if q not in hay:
                    continue
            out.append(r)
        return out

    def get_blocked_ads(
        self,
        mac: str | None = None,
        search: str = "",
        limit: int = 100,
        offset: int = 0,
    ) -> dict[str, Any]:
        filtered = self._filter_blocked_ads(mac=mac, search=search)
        clamped_limit = max(1, min(limit, 500))
        clamped_offset = max(0, offset)
        net_counts: dict[str, int] = {}
        ctx_counts: dict[str, int] = {}
        dev_seen: dict[str, str] = {}
        for r in filtered:
            net = r.get("ad_network") or r.get("ad_domain") or ""
            if net:
                net_counts[net] = net_counts.get(net, 0) + 1
            ctx = r.get("context_service") or r.get("context_site") or ""
            if ctx and ctx != "Background / Idle":
                ctx_counts[ctx] = ctx_counts.get(ctx, 0) + 1
        for r in self._blocked_ads:
            dev_seen.setdefault(r["mac"], r["device_name"])
        return {
            "total": len(filtered),
            "all_time_total": len(self._blocked_ads),
            "limit": clamped_limit,
            "offset": clamped_offset,
            "rows": filtered[clamped_offset : clamped_offset + clamped_limit],
            "top_ad_networks": [
                {"label": k, "count": v}
                for k, v in sorted(net_counts.items(), key=lambda x: -x[1])[:5]
            ],
            "top_context_sites": [
                {"label": k, "count": v}
                for k, v in sorted(ctx_counts.items(), key=lambda x: -x[1])[:5]
            ],
            "known_devices": [{"mac": m, "name": n} for m, n in dev_seen.items()],
        }

    def export_blocked_ads_csv(self, mac: str | None = None, search: str = "") -> str:
        rows = self._filter_blocked_ads(mac=mac, search=search)
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow([
            "Local Time",
            "UTC ISO Time",
            "Device",
            "MAC",
            "IP",
            "While Using (Service)",
            "While Using (Website)",
            "Ad Network / Target",
            "Blocked Ad Domain",
            "Reason",
        ])
        for r in rows:
            ts_val = float(r.get("ts") or 0.0)
            local_str = datetime.fromtimestamp(ts_val).strftime("%Y-%m-%d %H:%M:%S") if ts_val else ""
            utc_str = datetime.fromtimestamp(ts_val, tz=timezone.utc).isoformat() if ts_val else ""
            writer.writerow([
                local_str,
                utc_str,
                r.get("device_name") or "",
                r.get("mac") or "",
                r.get("client_ip") or "",
                r.get("context_service") or "",
                r.get("context_site") or "",
                r.get("ad_network") or "",
                r.get("ad_domain") or "",
                r.get("blocked_reason") or "Blocked (Ad)",
            ])
        return buf.getvalue()

    def set_adblock_enabled(self, enabled: bool) -> dict[str, Any]:
        self._adblock_enabled = bool(enabled)
        return {"ok": True, "dns_shield": self.get_dns_shield_state()}

    def update_adblock_list(self) -> dict[str, Any]:
        return {"ok": True, "count": 124, "updated_at": time.time(), "dns_shield": self.get_dns_shield_state()}

    def add_custom_dns_rule(self, scope: str, domain: str, action: str = "block") -> dict[str, Any]:
        norm = normalize_domain(domain)
        if not norm:
            return {"ok": False, "error": "Enter a valid domain name"}
        act = "allow" if action == "allow" else "block"
        if act == "allow":
            self._global_allow.add(norm)
            return {"ok": True, "domain": norm, "dns_shield": self.get_dns_shield_state()}
        if not scope or scope.lower() == "global":
            self._global_block.add(norm)
            return {"ok": True, "domain": norm, "dns_shield": self.get_dns_shield_state()}
        clean = scope.replace("-", ":").upper().strip()
        r = self._device_rules.setdefault(clean, {"blocked_apps": [], "custom_domains": set(), "adblock_bypass": False})
        r["custom_domains"].add(norm)
        return {"ok": True, "domain": norm, "device_rules": self._device_rule_summary(clean), "dns_shield": self.get_dns_shield_state()}

    def remove_custom_dns_rule(self, scope: str, domain: str, action: str = "block") -> dict[str, Any]:
        norm = normalize_domain(domain) or domain.lower().strip(".")
        if action == "allow":
            self._global_allow.discard(norm)
        elif not scope or scope.lower() == "global":
            self._global_block.discard(norm)
        else:
            clean = scope.replace("-", ":").upper().strip()
            r = self._device_rules.get(clean)
            if r:
                r["custom_domains"].discard(norm)
            return {"ok": True, "device_rules": self._device_rule_summary(clean), "dns_shield": self.get_dns_shield_state()}
        return {"ok": True, "dns_shield": self.get_dns_shield_state()}

    def set_device_filter_rules(
        self,
        mac: str,
        blocked_apps: list[str] | None = None,
        adblock_bypass: bool | None = None,
        block_trackers: bool | None = None,
    ) -> dict[str, Any]:
        clean = mac.replace("-", ":").upper().strip()
        r = self._device_rules.setdefault(
            clean,
            {"blocked_apps": [], "custom_domains": set(), "adblock_bypass": False, "block_trackers": False},
        )
        if blocked_apps is not None:
            r["blocked_apps"] = [a for a in blocked_apps if a in APP_CATALOG_BY_ID]
        if adblock_bypass is not None:
            r["adblock_bypass"] = bool(adblock_bypass)
        if block_trackers is not None:
            r["block_trackers"] = bool(block_trackers)
        return {"ok": True, "mac": clean, "device_rules": self._device_rule_summary(clean), "dns_shield": self.get_dns_shield_state()}

    def set_device_block_trackers(self, mac: str, enabled: bool) -> dict[str, Any]:
        return self.set_device_filter_rules(mac, block_trackers=bool(enabled))

    def fix_all_dns(self, refresh_devices: bool = False) -> dict[str, Any]:
        if self._dns_mode == "default":
            self._dns_mode = "fallback"
        for dev in self._devices.values():
            dev["dns_state"] = "active"
            dev["dns_hint"] = f"DNS monitored ({dev.get('dns_queries_1h', 12)} queries / 1h)"
        return {
            "ok": True,
            "mode": self._dns_mode,
            "refreshed_devices": bool(refresh_devices),
            "demo": True,
        }

    def get_spy_o_meter(self, hours: int = 24) -> dict[str, Any]:
        clamped_hours = 0 if hours == 0 else max(1, min(int(hours), 8760))
        scale = 1 if clamped_hours == 24 else (5 if clamped_hours == 168 else (18 if clamped_hours == 720 else 30))
        demo_tracker_profiles: dict[str, tuple[int, list[tuple[str, int]]]] = {
            "02:1A:2B:00:00:02": (
                220,
                [
                    ("samsungads.com", 48),
                    ("gpm.samsungqbe.com", 32),
                    ("trackedevt.1rx.io", 26),
                    ("ter-jrnl-me.vidaahub.com", 18),
                ],
            ),
            "02:1A:2B:00:00:04": (
                310,
                [
                    ("firebaselogging.googleapis.com", 28),
                    ("app.adjust.com", 19),
                    ("googleads.g.doubleclick.net", 24),
                    ("analytics.us.tiktok.com", 15),
                ],
            ),
            "02:1A:2B:00:00:03": (
                290,
                [
                    ("events.telemetry.data.nvidia.com", 26),
                    ("events.data.microsoft.com", 14),
                    ("sentry.io", 6),
                ],
            ),
            "02:1A:2B:00:00:05": (
                180,
                [
                    ("metrics.icloud.com", 12),
                    ("iadsdk.apple.com", 8),
                    ("applovin.com", 6),
                ],
            ),
            "02:1A:2B:00:00:01": (
                340,
                [
                    ("browser.events.data.msn.com", 6),
                    ("sentry.io", 3),
                ],
            ),
        }

        cat_totals = {
            "Smart TV / CTV": 0,
            "OS & Device Telemetry": 0,
            "Ad Networks": 0,
            "App Analytics & SDKs": 0,
        }
        devices_out: list[dict[str, Any]] = []
        tot_q = 0
        tot_trk = 0
        tot_blk = 0

        for mac, dev in self._devices.items():
            rules = self._device_rule_summary(mac)
            blk_trk = bool(rules.get("block_trackers"))
            base_total, raw_trackers = demo_tracker_profiles.get(mac, (90, []))
            total_q = base_total * scale
            cat_counts = {k: 0 for k in cat_totals}
            top_list: list[dict[str, Any]] = []
            trk_sum = 0
            blk_sum = 0
            unique_leaked = 0

            for dom, base_hits in raw_trackers:
                hits = base_hits * scale
                cls = classify_tracker_domain(dom) or {"category": "Ad Networks", "network": classify_ad_network(dom)}
                cat = cls["category"]
                cat_counts[cat] = cat_counts.get(cat, 0) + hits
                cat_totals[cat] = cat_totals.get(cat, 0) + hits
                blocked = hits if blk_trk else (round(hits * 0.45) if (self._adblock_enabled and not rules.get("adblock_bypass") and cat == "Ad Networks") else 0)
                trk_sum += hits
                blk_sum += blocked
                if hits - blocked > 0:
                    unique_leaked += 1
                top_list.append({
                    "domain": dom,
                    "network": cls["network"],
                    "category": cat,
                    "hits": hits,
                    "blocked": blocked,
                })

            lq = max(0, trk_sum - blk_sum)
            tot_q += total_q
            tot_trk += trk_sum
            tot_blk += blk_sum
            g = compute_privacy_grade(total_q, trk_sum, blk_sum, unique_leaked)
            devices_out.append({
                "mac": mac,
                "display_name": dev.get("nickname") or dev["hostname"],
                "vendor": dev.get("vendor") or "",
                "band": dev.get("band") or "",
                "is_online": bool(dev.get("is_online")),
                "is_this_pc": bool(dev.get("is_this_pc")),
                "block_trackers": blk_trk,
                "adblock_bypass": bool(rules.get("adblock_bypass")),
                "total_queries": total_q,
                "tracker_queries": trk_sum,
                "blocked_tracker_queries": blk_sum,
                "leaked_tracker_queries": lq,
                "tracker_pct": round((trk_sum / total_q) * 100.0, 1) if total_q else 0.0,
                "leak_pct": round((lq / total_q) * 100.0, 1) if total_q else 0.0,
                "unique_trackers": len(raw_trackers),
                "score": g["score"],
                "grade": g["grade"],
                "grade_label": g["label"],
                "category_counts": cat_counts,
                "top_trackers": sorted(top_list, key=lambda x: -x["hits"])[:6],
            })

        devices_out.sort(key=lambda x: (x["score"] is None, x["score"] if x["score"] is not None else 999, -x["tracker_queries"]))
        graded = [d for d in devices_out if d["score"] is not None]
        house_score = round(sum(d["score"] for d in graded) / len(graded)) if graded else None
        if house_score is None:
            house_grade = "—"
        elif house_score >= 95:
            house_grade = "A+"
        elif house_score >= 88:
            house_grade = "A"
        elif house_score >= 76:
            house_grade = "B"
        elif house_score >= 60:
            house_grade = "C"
        elif house_score >= 42:
            house_grade = "D"
        else:
            house_grade = "F"

        noisiest = max(devices_out, key=lambda x: x["tracker_queries"], default=None)
        return {
            "hours": clamped_hours,
            "household_score": house_score,
            "household_grade": house_grade,
            "total_queries": tot_q,
            "total_tracker_hits": tot_trk,
            "total_blocked_hits": tot_blk,
            "total_leaked_hits": max(0, tot_trk - tot_blk),
            "tracker_pct": round((tot_trk / tot_q) * 100.0, 1) if tot_q else 0.0,
            "leakiest_device": {
                "mac": noisiest["mac"],
                "display_name": noisiest["display_name"],
                "tracker_queries": noisiest["tracker_queries"],
                "grade": noisiest["grade"],
            } if noisiest else None,
            "category_totals": cat_totals,
            "devices": devices_out,
        }

    def refresh_all_devices_dns(self) -> dict[str, Any]:
        return {"ok": True, "radios": 2, "lease_sec": 3600, "demo": True}

    def set_bandwidth_cap(
        self,
        mac: str,
        down_kbps: int,
        up_kbps: int,
        precedence: int = 5,
    ) -> dict[str, Any]:
        clean = mac.replace("-", ":").upper().strip()
        dev = self._devices.get(clean)
        if not dev:
            return {"ok": False, "error": "Device not found"}
        cap_obj = {
            "mac": clean,
            "ip": dev["ip"],
            "display_name": dev.get("nickname") or dev["hostname"],
            "down_kbps": max(128, min(79999, int(down_kbps))) if int(down_kbps) > 0 else 79999,
            "up_kbps": max(64, min(19999, int(up_kbps))) if int(up_kbps) > 0 else 19999,
            "precedence": max(1, min(8, int(precedence))),
            "updated_at": time.time(),
        }
        self._bandwidth_caps[clean] = cap_obj
        return {
            "ok": True,
            "mac": clean,
            "cap": cap_obj,
            "bandwidth_control": {
                "supported": True,
                "enabled": True,
                "down_total_kbps": 79999,
                "up_total_kbps": 19999,
                "capped_devices": list(self._bandwidth_caps.values()),
            },
        }

    def remove_bandwidth_cap(self, mac: str) -> dict[str, Any]:
        clean = mac.replace("-", ":").upper().strip()
        self._bandwidth_caps.pop(clean, None)
        return {
            "ok": True,
            "mac": clean,
            "bandwidth_control": {
                "supported": True,
                "enabled": bool(self._bandwidth_caps),
                "down_total_kbps": 79999,
                "up_total_kbps": 19999,
                "capped_devices": list(self._bandwidth_caps.values()),
            },
        }

    def get_storage_stats(self) -> dict[str, Any]:
        return {
            "db_path": "demo (in-memory)",
            "db_size_bytes": 6_800_000,
            "permanent_mode": True,
            "oldest_ts": self._start_ts - 86400 * 30,
            "counts": {
                "network_hourly": 720,
                "device_hourly": 2880,
                "device_site_usage": 480,
                "dns_visits": len(self._visits),
                "presence_events": 140,
                "blocked_ads_log": len(self._blocked_ads),
                "devices": len(self._devices),
            },
        }

    def get_lan_session_secret(self) -> str:
        return "demo-session-secret"

    def get_lan_access_config(self) -> dict[str, Any]:
        url = "http://192.168.1.101:8765"
        return {
            "enabled": bool(self._latest_state.get("lan_access", {}).get("enabled")),
            "has_pin": True,
            "lan_ip": "192.168.1.101",
            "port": 8765,
            "url": url,
            "qr_svg": make_qr_svg(url, size=180),
        }

    def set_lan_access_config(self, *, enabled: bool, pin: str | None = None) -> dict[str, Any]:
        self._latest_state.setdefault("lan_access", {})["enabled"] = bool(enabled)
        return {"ok": True, "lan_access": self.get_lan_access_config()}

    def verify_lan_pin(self, pin: str) -> bool:
        return pin == "1234"

    def get_local_dns_records(self) -> list[dict[str, Any]]:
        return sorted(self._local_domains, key=lambda r: r["hostname"])

    def add_local_dns_record(self, hostname: str, ip: str, label: str = "") -> dict[str, Any]:
        s = (hostname or "").strip().lower().strip(".")
        if "." not in s and s:
            s = f"{s}.home"
        if not s.endswith((".home", ".lan")):
            return {"ok": False, "error": "Enter a valid .home or .lan hostname"}
        clean_ip = (ip or "").strip()
        if not clean_ip:
            return {"ok": False, "error": "Enter a valid IPv4 address"}
        self._local_domains = [r for r in self._local_domains if r["hostname"] != s]
        self._local_domains.append({"hostname": s, "ip": clean_ip, "label": label.strip(), "created_at": time.time()})
        return {"ok": True, "hostname": s, "ip": clean_ip, "records": self.get_local_dns_records()}

    def delete_local_dns_record(self, hostname: str) -> dict[str, Any]:
        clean = (hostname or "").lower().strip(".")
        self._local_domains = [r for r in self._local_domains if r["hostname"] != clean]
        return {"ok": True, "records": self.get_local_dns_records()}

    def get_guest_wifi_state(self, force: bool = False) -> dict[str, Any]:
        st = dict(self._guest_wifi)
        pw = st["password"] if st["has_password"] else ""
        st["qr_svg"] = make_qr_svg(wifi_qr_payload(st["ssid"], pw), size=200)
        return st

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
        duration_min: int = 0,
    ) -> dict[str, Any]:
        self._guest_wifi["enabled"] = bool(enabled)
        if ssid.strip():
            self._guest_wifi["ssid"] = ssid.strip()
            self._guest_wifi["ssid_5g"] = f"{ssid.strip()[:29]}_5G"
        if enabled:
            self._guest_wifi["password"] = password or ""
            self._guest_wifi["has_password"] = bool(password)
            self._guest_wifi["down_kbps"] = max(0, int(down_kbps))
            self._guest_wifi["up_kbps"] = max(0, int(up_kbps))
            self._guest_wifi["tc_enabled"] = bool(down_kbps > 0 or up_kbps > 0)
            self._guest_wifi["isolate_clients"] = bool(isolate_clients)
            self._guest_wifi["allow_lan"] = bool(allow_lan)
            self._guest_wifi["expires_at"] = (time.time() + int(duration_min) * 60) if duration_min > 0 else None
        else:
            self._guest_wifi["expires_at"] = None
        return {"ok": True, "guest_wifi": self.get_guest_wifi_state(force=True)}

    async def start(self) -> None:
        self._task = asyncio.create_task(self._loop())

    async def stop(self) -> None:
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass

    async def _loop(self) -> None:
        while True:
            await asyncio.sleep(self.poll_interval)
            if not self._paused:
                state = self.tick_and_get_state()
                self._broadcast(state)
