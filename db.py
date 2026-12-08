"""SQLite persistence layer for WiFi Pulse (WAL mode)."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any


class MonitorDB:
    """Thread-safe SQLite store for devices, network samples, and per-device samples."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self._lock = threading.Lock()
        self._sample_writes = 0
        self._conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute("PRAGMA synchronous=NORMAL;")
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS devices (
                    mac TEXT PRIMARY KEY,
                    nickname TEXT,
                    hostname TEXT,
                    ip TEXT,
                    vendor TEXT,
                    is_private_mac INTEGER DEFAULT 0,
                    conn_type TEXT,
                    band TEXT,
                    first_seen REAL NOT NULL,
                    connected_since REAL NOT NULL,
                    last_seen REAL NOT NULL,
                    is_online INTEGER DEFAULT 1,
                    session_dl_bytes REAL DEFAULT 0,
                    session_ul_bytes REAL DEFAULT 0,
                    session_dl_pkts INTEGER DEFAULT 0,
                    session_ul_pkts INTEGER DEFAULT 0,
                    total_dl_bytes REAL DEFAULT 0,
                    total_ul_bytes REAL DEFAULT 0,
                    total_dl_pkts INTEGER DEFAULT 0,
                    total_ul_pkts INTEGER DEFAULT 0,
                    router_assoc_dl_pkts INTEGER DEFAULT 0,
                    router_assoc_ul_pkts INTEGER DEFAULT 0
                );
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS network_samples (
                    ts REAL PRIMARY KEY,
                    total_dl_bps REAL,
                    total_ul_bps REAL,
                    gw_rtt_ms REAL,
                    wan_rtt_ms REAL,
                    rssi_dbm INTEGER,
                    rx_rate_mbps REAL,
                    tx_rate_mbps REAL,
                    dsl_crc_errors INTEGER,
                    dsl_snr_down_db REAL,
                    online_count INTEGER,
                    diagnosis_code TEXT
                );
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS device_samples (
                    ts REAL NOT NULL,
                    mac TEXT NOT NULL,
                    dl_bps REAL NOT NULL,
                    ul_bps REAL NOT NULL,
                    PRIMARY KEY (ts, mac)
                );
                """
            )
            cur.execute("CREATE INDEX IF NOT EXISTS idx_device_samples_mac_ts ON device_samples(mac, ts);")
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS device_domains (
                    mac TEXT NOT NULL,
                    domain TEXT NOT NULL,
                    service TEXT NOT NULL,
                    hit_count INTEGER DEFAULT 1,
                    first_seen REAL NOT NULL,
                    last_seen REAL NOT NULL,
                    PRIMARY KEY (mac, domain)
                );
                """
            )
            cur.execute("CREATE INDEX IF NOT EXISTS idx_device_domains_mac_last ON device_domains(mac, last_seen DESC);")
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS dns_visits (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    mac TEXT NOT NULL,
                    client_ip TEXT NOT NULL,
                    domain TEXT NOT NULL,
                    service TEXT NOT NULL,
                    qtype INTEGER DEFAULT 1
                );
                """
            )
            cur.execute("CREATE INDEX IF NOT EXISTS idx_dns_visits_mac_ts ON dns_visits(mac, ts DESC);")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_dns_visits_ts ON dns_visits(ts DESC);")
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS presence_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    mac TEXT NOT NULL,
                    event TEXT NOT NULL,
                    band TEXT,
                    ip TEXT
                );
                """
            )
            cur.execute("CREATE INDEX IF NOT EXISTS idx_presence_mac_ts ON presence_events(mac, ts DESC);")
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS device_site_usage (
                    mac TEXT NOT NULL,
                    site TEXT NOT NULL,
                    service TEXT NOT NULL,
                    category TEXT NOT NULL,
                    day TEXT NOT NULL,
                    dl_bytes REAL DEFAULT 0,
                    ul_bytes REAL DEFAULT 0,
                    active_sec REAL DEFAULT 0,
                    last_seen REAL NOT NULL,
                    PRIMARY KEY (mac, site, day)
                );
                """
            )
            cur.execute("CREATE INDEX IF NOT EXISTS idx_site_usage_mac_day ON device_site_usage(mac, day DESC);")
            cur.execute(
                "DELETE FROM device_site_usage WHERE site GLOB '[0-9]*' AND site NOT GLOB '*[a-zA-Z]*';"
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS blocked_devices (
                    mac TEXT PRIMARY KEY,
                    ip TEXT DEFAULT '',
                    display_name TEXT DEFAULT '',
                    dns_blocked INTEGER DEFAULT 0,
                    updated_at REAL NOT NULL
                );
                """
            )
            try:
                cur.execute("ALTER TABLE dns_visits ADD COLUMN blocked_reason TEXT DEFAULT '';")
            except sqlite3.OperationalError:
                pass
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS dns_shield_settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS dns_custom_rules (
                    scope TEXT NOT NULL,
                    domain TEXT NOT NULL,
                    action TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    PRIMARY KEY (scope, domain, action)
                );
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS dns_device_rules (
                    mac TEXT PRIMARY KEY,
                    blocked_apps TEXT DEFAULT '[]',
                    adblock_bypass INTEGER DEFAULT 0,
                    block_trackers INTEGER DEFAULT 0,
                    updated_at REAL NOT NULL
                );
                """
            )
            try:
                cur.execute("ALTER TABLE dns_device_rules ADD COLUMN block_trackers INTEGER DEFAULT 0;")
            except sqlite3.OperationalError:
                pass
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS blocked_ads_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    mac TEXT NOT NULL,
                    client_ip TEXT NOT NULL,
                    device_name TEXT DEFAULT '',
                    ad_domain TEXT NOT NULL,
                    ad_network TEXT DEFAULT '',
                    blocked_reason TEXT NOT NULL DEFAULT 'Blocked (Ad)',
                    context_site TEXT DEFAULT '',
                    context_service TEXT DEFAULT '',
                    qtype INTEGER DEFAULT 1
                );
                """
            )
            cur.execute("CREATE INDEX IF NOT EXISTS idx_blocked_ads_ts ON blocked_ads_log(ts DESC);")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_blocked_ads_mac_ts ON blocked_ads_log(mac, ts DESC);")
            backfilled = cur.execute(
                "SELECT value FROM dns_shield_settings WHERE key = 'blocked_ads_backfilled';"
            ).fetchone()
            if not backfilled or str(backfilled["value"]) != "1":
                from dns_filter import classify_ad_network

                existing_ads = cur.execute(
                    """
                    SELECT v.ts, v.mac, v.client_ip, v.domain, v.qtype,
                           COALESCE(NULLIF(d.nickname, ''), NULLIF(d.hostname, ''), v.client_ip) AS device_name
                    FROM dns_visits v
                    LEFT JOIN devices d ON d.mac = v.mac
                    WHERE v.blocked_reason = 'Blocked (Ad)'
                    ORDER BY v.ts ASC
                    """
                ).fetchall()
                if existing_ads:
                    cur.executemany(
                        """
                        INSERT INTO blocked_ads_log (
                            ts, mac, client_ip, device_name, ad_domain, ad_network,
                            blocked_reason, context_site, context_service, qtype
                        ) VALUES (?, ?, ?, ?, ?, ?, 'Blocked (Ad)', '', '', ?)
                        """,
                        [
                            (
                                r["ts"],
                                r["mac"],
                                r["client_ip"],
                                r["device_name"] or r["client_ip"],
                                r["domain"],
                                classify_ad_network(r["domain"]),
                                r["qtype"] or 1,
                            )
                            for r in existing_ads
                        ],
                    )
                cur.execute(
                    "INSERT OR REPLACE INTO dns_shield_settings (key, value) VALUES ('blocked_ads_backfilled', '1');"
                )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS device_bandwidth_caps (
                    mac TEXT PRIMARY KEY,
                    ip TEXT DEFAULT '',
                    display_name TEXT DEFAULT '',
                    down_kbps INTEGER NOT NULL,
                    up_kbps INTEGER NOT NULL,
                    precedence INTEGER DEFAULT 5,
                    updated_at REAL NOT NULL
                );
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS local_dns_records (
                    hostname TEXT PRIMARY KEY,
                    ip TEXT NOT NULL,
                    label TEXT DEFAULT '',
                    created_at REAL NOT NULL
                );
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS network_hourly (
                    hour_ts INTEGER PRIMARY KEY,
                    day TEXT NOT NULL,
                    hour INTEGER NOT NULL,
                    dow INTEGER NOT NULL,
                    sample_count INTEGER DEFAULT 0,
                    dl_bytes REAL DEFAULT 0,
                    ul_bytes REAL DEFAULT 0,
                    sum_dl_bps REAL DEFAULT 0,
                    peak_dl_bps REAL DEFAULT 0,
                    sum_ul_bps REAL DEFAULT 0,
                    peak_ul_bps REAL DEFAULT 0,
                    sum_gw_rtt_ms REAL DEFAULT 0,
                    gw_rtt_count INTEGER DEFAULT 0,
                    sum_wan_rtt_ms REAL DEFAULT 0,
                    wan_rtt_count INTEGER DEFAULT 0,
                    max_wan_rtt_ms REAL DEFAULT 0,
                    dsl_crc_delta INTEGER DEFAULT 0,
                    min_snr_down_db REAL,
                    max_online_count INTEGER DEFAULT 0
                );
                """
            )
            cur.execute("CREATE INDEX IF NOT EXISTS idx_network_hourly_day ON network_hourly(day);")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_network_hourly_dow_hr ON network_hourly(dow, hour);")
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS device_hourly (
                    mac TEXT NOT NULL,
                    hour_ts INTEGER NOT NULL,
                    day TEXT NOT NULL,
                    hour INTEGER NOT NULL,
                    dow INTEGER NOT NULL,
                    sample_count INTEGER DEFAULT 0,
                    dl_bytes REAL DEFAULT 0,
                    ul_bytes REAL DEFAULT 0,
                    sum_dl_bps REAL DEFAULT 0,
                    peak_dl_bps REAL DEFAULT 0,
                    sum_ul_bps REAL DEFAULT 0,
                    peak_ul_bps REAL DEFAULT 0,
                    active_sec REAL DEFAULT 0,
                    top_service TEXT DEFAULT '',
                    top_category TEXT DEFAULT '',
                    PRIMARY KEY (mac, hour_ts)
                );
                """
            )
            cur.execute("CREATE INDEX IF NOT EXISTS idx_device_hourly_day ON device_hourly(day);")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_device_hourly_mac_dow_hr ON device_hourly(mac, dow, hour);")

            hourly_bf = cur.execute(
                "SELECT value FROM dns_shield_settings WHERE key = 'hourly_backfilled';"
            ).fetchone()
            if not hourly_bf or str(hourly_bf["value"]) != "1":
                net_agg = cur.execute(
                    """
                    SELECT
                        (CAST(ts / 3600 AS INTEGER) * 3600) AS hour_ts,
                        COUNT(*) AS cnt,
                        SUM(COALESCE(total_dl_bps, 0)) AS sum_dl,
                        MAX(COALESCE(total_dl_bps, 0)) AS peak_dl,
                        SUM(COALESCE(total_ul_bps, 0)) AS sum_ul,
                        MAX(COALESCE(total_ul_bps, 0)) AS peak_ul,
                        SUM(CASE WHEN gw_rtt_ms IS NOT NULL THEN gw_rtt_ms ELSE 0 END) AS sum_gw,
                        SUM(CASE WHEN gw_rtt_ms IS NOT NULL THEN 1 ELSE 0 END) AS cnt_gw,
                        SUM(CASE WHEN wan_rtt_ms IS NOT NULL THEN wan_rtt_ms ELSE 0 END) AS sum_wan,
                        SUM(CASE WHEN wan_rtt_ms IS NOT NULL THEN 1 ELSE 0 END) AS cnt_wan,
                        MAX(COALESCE(wan_rtt_ms, 0)) AS max_wan,
                        MIN(dsl_snr_down_db) AS min_snr,
                        MAX(COALESCE(online_count, 0)) AS max_online
                    FROM network_samples
                    GROUP BY hour_ts
                    """
                ).fetchall()
                for row in net_agg:
                    hts = int(row["hour_ts"])
                    dt_obj = datetime.fromtimestamp(hts)
                    cur.execute(
                        """
                        INSERT OR IGNORE INTO network_hourly (
                            hour_ts, day, hour, dow, sample_count, dl_bytes, ul_bytes,
                            sum_dl_bps, peak_dl_bps, sum_ul_bps, peak_ul_bps,
                            sum_gw_rtt_ms, gw_rtt_count, sum_wan_rtt_ms, wan_rtt_count,
                            max_wan_rtt_ms, dsl_crc_delta, min_snr_down_db, max_online_count
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
                        """,
                        (
                            hts,
                            dt_obj.strftime("%Y-%m-%d"),
                            dt_obj.hour,
                            dt_obj.weekday(),
                            int(row["cnt"] or 0),
                            (float(row["sum_dl"] or 0.0) * 2.0) / 8.0,
                            (float(row["sum_ul"] or 0.0) * 2.0) / 8.0,
                            float(row["sum_dl"] or 0.0),
                            float(row["peak_dl"] or 0.0),
                            float(row["sum_ul"] or 0.0),
                            float(row["peak_ul"] or 0.0),
                            float(row["sum_gw"] or 0.0),
                            int(row["cnt_gw"] or 0),
                            float(row["sum_wan"] or 0.0),
                            int(row["cnt_wan"] or 0),
                            float(row["max_wan"] or 0.0),
                            row["min_snr"],
                            int(row["max_online"] or 0),
                        ),
                    )
                dev_agg = cur.execute(
                    """
                    SELECT
                        mac,
                        (CAST(ts / 3600 AS INTEGER) * 3600) AS hour_ts,
                        COUNT(*) AS cnt,
                        SUM(COALESCE(dl_bps, 0)) AS sum_dl,
                        MAX(COALESCE(dl_bps, 0)) AS peak_dl,
                        SUM(COALESCE(ul_bps, 0)) AS sum_ul,
                        MAX(COALESCE(ul_bps, 0)) AS peak_ul,
                        SUM(CASE WHEN (dl_bps + ul_bps) >= 5000 THEN 2.0 ELSE 0.0 END) AS active_sec
                    FROM device_samples
                    GROUP BY mac, hour_ts
                    """
                ).fetchall()
                for row in dev_agg:
                    hts = int(row["hour_ts"])
                    dt_obj = datetime.fromtimestamp(hts)
                    cur.execute(
                        """
                        INSERT OR IGNORE INTO device_hourly (
                            mac, hour_ts, day, hour, dow, sample_count,
                            dl_bytes, ul_bytes, sum_dl_bps, peak_dl_bps,
                            sum_ul_bps, peak_ul_bps, active_sec, top_service, top_category
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', '')
                        """,
                        (
                            row["mac"],
                            hts,
                            dt_obj.strftime("%Y-%m-%d"),
                            dt_obj.hour,
                            dt_obj.weekday(),
                            int(row["cnt"] or 0),
                            (float(row["sum_dl"] or 0.0) * 2.0) / 8.0,
                            (float(row["sum_ul"] or 0.0) * 2.0) / 8.0,
                            float(row["sum_dl"] or 0.0),
                            float(row["peak_dl"] or 0.0),
                            float(row["sum_ul"] or 0.0),
                            float(row["peak_ul"] or 0.0),
                            float(row["active_sec"] or 0.0),
                        ),
                    )
                cur.execute(
                    "INSERT OR REPLACE INTO dns_shield_settings (key, value) VALUES ('hourly_backfilled', '1');"
                )
            # Remove any leftover opt-out canary rows from earlier versions
            cur.execute("DELETE FROM device_domains WHERE domain = '_dns.resolver.arpa' OR domain LIKE '%._dns.resolver.arpa'")
            cur.execute("DELETE FROM dns_visits WHERE domain = '_dns.resolver.arpa' OR domain LIKE '%._dns.resolver.arpa'")
            self._conn.commit()

    def load_devices(self) -> dict[str, dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM devices").fetchall()
            return {row["mac"]: dict(row) for row in rows}

    def upsert_devices(self, devices: list[dict[str, Any]]) -> None:
        if not devices:
            return
        with self._lock:
            self._conn.executemany(
                """
                INSERT INTO devices (
                    mac, nickname, hostname, ip, vendor, is_private_mac,
                    conn_type, band, first_seen, connected_since, last_seen, is_online,
                    session_dl_bytes, session_ul_bytes, session_dl_pkts, session_ul_pkts,
                    total_dl_bytes, total_ul_bytes, total_dl_pkts, total_ul_pkts,
                    router_assoc_dl_pkts, router_assoc_ul_pkts
                ) VALUES (
                    :mac, :nickname, :hostname, :ip, :vendor, :is_private_mac,
                    :conn_type, :band, :first_seen, :connected_since, :last_seen, :is_online,
                    :session_dl_bytes, :session_ul_bytes, :session_dl_pkts, :session_ul_pkts,
                    :total_dl_bytes, :total_ul_bytes, :total_dl_pkts, :total_ul_pkts,
                    :router_assoc_dl_pkts, :router_assoc_ul_pkts
                )
                ON CONFLICT(mac) DO UPDATE SET
                    nickname = COALESCE(excluded.nickname, devices.nickname),
                    hostname = excluded.hostname,
                    ip = excluded.ip,
                    vendor = excluded.vendor,
                    is_private_mac = excluded.is_private_mac,
                    conn_type = excluded.conn_type,
                    band = excluded.band,
                    connected_since = excluded.connected_since,
                    last_seen = excluded.last_seen,
                    is_online = excluded.is_online,
                    session_dl_bytes = excluded.session_dl_bytes,
                    session_ul_bytes = excluded.session_ul_bytes,
                    session_dl_pkts = excluded.session_dl_pkts,
                    session_ul_pkts = excluded.session_ul_pkts,
                    total_dl_bytes = excluded.total_dl_bytes,
                    total_ul_bytes = excluded.total_ul_bytes,
                    total_dl_pkts = excluded.total_dl_pkts,
                    total_ul_pkts = excluded.total_ul_pkts,
                    router_assoc_dl_pkts = excluded.router_assoc_dl_pkts,
                    router_assoc_ul_pkts = excluded.router_assoc_ul_pkts
                """,
                devices,
            )
            self._conn.commit()

    def set_nickname(self, mac: str, nickname: str | None) -> bool:
        clean_mac = mac.replace("-", ":").upper().strip()
        clean_nick = nickname.strip() if nickname and nickname.strip() else None
        with self._lock:
            cur = self._conn.execute(
                "UPDATE devices SET nickname = ? WHERE mac = ?",
                (clean_nick, clean_mac),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def reset_sessions(self, now: float) -> None:
        with self._lock:
            self._conn.execute(
                """
                UPDATE devices SET
                    connected_since = CASE WHEN is_online = 1 THEN ? ELSE connected_since END,
                    session_dl_bytes = 0,
                    session_ul_bytes = 0,
                    session_dl_pkts = 0,
                    session_ul_pkts = 0
                """,
                (now,),
            )
            self._conn.commit()

    def record_samples(
        self,
        network_sample: dict[str, Any],
        device_samples: list[tuple[float, str, float, float]],
        *,
        dt_sec: float = 2.0,
        crc_delta: int = 0,
        device_hourly_meta: dict[str, tuple[float, float, float, str, str]] | None = None,
    ) -> None:
        now = float(network_sample["ts"])
        dt_clamped = max(0.5, min(float(dt_sec), 30.0))
        dt_obj = datetime.fromtimestamp(now)
        hour_ts = int(now // 3600) * 3600
        day_str = dt_obj.strftime("%Y-%m-%d")
        hour_num = dt_obj.hour
        dow_num = dt_obj.weekday()

        tot_dl_bps = float(network_sample.get("total_dl_bps") or 0.0)
        tot_ul_bps = float(network_sample.get("total_ul_bps") or 0.0)
        gw_rtt = network_sample.get("gw_rtt_ms")
        wan_rtt = network_sample.get("wan_rtt_ms")
        snr_down = network_sample.get("dsl_snr_down_db")
        online_cnt = int(network_sample.get("online_count") or 0)
        net_dl_bytes = (tot_dl_bps * dt_clamped) / 8.0
        net_ul_bytes = (tot_ul_bps * dt_clamped) / 8.0

        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO network_samples (
                    ts, total_dl_bps, total_ul_bps, gw_rtt_ms, wan_rtt_ms,
                    rssi_dbm, rx_rate_mbps, tx_rate_mbps, dsl_crc_errors,
                    dsl_snr_down_db, online_count, diagnosis_code
                ) VALUES (
                    :ts, :total_dl_bps, :total_ul_bps, :gw_rtt_ms, :wan_rtt_ms,
                    :rssi_dbm, :rx_rate_mbps, :tx_rate_mbps, :dsl_crc_errors,
                    :dsl_snr_down_db, :online_count, :diagnosis_code
                )
                """,
                network_sample,
            )
            self._conn.execute(
                """
                INSERT INTO network_hourly (
                    hour_ts, day, hour, dow, sample_count, dl_bytes, ul_bytes,
                    sum_dl_bps, peak_dl_bps, sum_ul_bps, peak_ul_bps,
                    sum_gw_rtt_ms, gw_rtt_count, sum_wan_rtt_ms, wan_rtt_count,
                    max_wan_rtt_ms, dsl_crc_delta, min_snr_down_db, max_online_count
                ) VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(hour_ts) DO UPDATE SET
                    sample_count = network_hourly.sample_count + 1,
                    dl_bytes = network_hourly.dl_bytes + excluded.dl_bytes,
                    ul_bytes = network_hourly.ul_bytes + excluded.ul_bytes,
                    sum_dl_bps = network_hourly.sum_dl_bps + excluded.sum_dl_bps,
                    peak_dl_bps = MAX(network_hourly.peak_dl_bps, excluded.peak_dl_bps),
                    sum_ul_bps = network_hourly.sum_ul_bps + excluded.sum_ul_bps,
                    peak_ul_bps = MAX(network_hourly.peak_ul_bps, excluded.peak_ul_bps),
                    sum_gw_rtt_ms = network_hourly.sum_gw_rtt_ms + excluded.sum_gw_rtt_ms,
                    gw_rtt_count = network_hourly.gw_rtt_count + excluded.gw_rtt_count,
                    sum_wan_rtt_ms = network_hourly.sum_wan_rtt_ms + excluded.sum_wan_rtt_ms,
                    wan_rtt_count = network_hourly.wan_rtt_count + excluded.wan_rtt_count,
                    max_wan_rtt_ms = MAX(network_hourly.max_wan_rtt_ms, excluded.max_wan_rtt_ms),
                    dsl_crc_delta = network_hourly.dsl_crc_delta + excluded.dsl_crc_delta,
                    min_snr_down_db = CASE
                        WHEN network_hourly.min_snr_down_db IS NULL THEN excluded.min_snr_down_db
                        WHEN excluded.min_snr_down_db IS NULL THEN network_hourly.min_snr_down_db
                        ELSE MIN(network_hourly.min_snr_down_db, excluded.min_snr_down_db)
                    END,
                    max_online_count = MAX(network_hourly.max_online_count, excluded.max_online_count)
                """,
                (
                    hour_ts,
                    day_str,
                    hour_num,
                    dow_num,
                    net_dl_bytes,
                    net_ul_bytes,
                    tot_dl_bps,
                    tot_dl_bps,
                    tot_ul_bps,
                    tot_ul_bps,
                    float(gw_rtt) if gw_rtt is not None else 0.0,
                    1 if gw_rtt is not None else 0,
                    float(wan_rtt) if wan_rtt is not None else 0.0,
                    1 if wan_rtt is not None else 0,
                    float(wan_rtt) if wan_rtt is not None else 0.0,
                    max(0, int(crc_delta)),
                    float(snr_down) if snr_down is not None else None,
                    online_cnt,
                ),
            )
            if device_samples:
                self._conn.executemany(
                    "INSERT OR REPLACE INTO device_samples (ts, mac, dl_bps, ul_bps) VALUES (?, ?, ?, ?)",
                    device_samples,
                )
                dev_hourly_rows: list[tuple[Any, ...]] = []
                for _ts, mac, dl_bps, ul_bps in device_samples:
                    meta = device_hourly_meta.get(mac) if device_hourly_meta else None
                    if meta is not None:
                        d_dl_b, d_ul_b, act_sec, top_svc, top_cat = meta
                    else:
                        d_dl_b = (float(dl_bps) * dt_clamped) / 8.0
                        d_ul_b = (float(ul_bps) * dt_clamped) / 8.0
                        act_sec = dt_clamped if (dl_bps + ul_bps) >= 5000.0 else 0.0
                        top_svc = ""
                        top_cat = ""
                    dev_hourly_rows.append((
                        mac,
                        hour_ts,
                        day_str,
                        hour_num,
                        dow_num,
                        d_dl_b,
                        d_ul_b,
                        float(dl_bps),
                        float(dl_bps),
                        float(ul_bps),
                        float(ul_bps),
                        float(act_sec),
                        top_svc or "",
                        top_cat or "",
                    ))
                self._conn.executemany(
                    """
                    INSERT INTO device_hourly (
                        mac, hour_ts, day, hour, dow, sample_count,
                        dl_bytes, ul_bytes, sum_dl_bps, peak_dl_bps,
                        sum_ul_bps, peak_ul_bps, active_sec, top_service, top_category
                    ) VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(mac, hour_ts) DO UPDATE SET
                        sample_count = device_hourly.sample_count + 1,
                        dl_bytes = device_hourly.dl_bytes + excluded.dl_bytes,
                        ul_bytes = device_hourly.ul_bytes + excluded.ul_bytes,
                        sum_dl_bps = device_hourly.sum_dl_bps + excluded.sum_dl_bps,
                        peak_dl_bps = MAX(device_hourly.peak_dl_bps, excluded.peak_dl_bps),
                        sum_ul_bps = device_hourly.sum_ul_bps + excluded.sum_ul_bps,
                        peak_ul_bps = MAX(device_hourly.peak_ul_bps, excluded.peak_ul_bps),
                        active_sec = device_hourly.active_sec + excluded.active_sec,
                        top_service = COALESCE(NULLIF(excluded.top_service, ''), device_hourly.top_service),
                        top_category = COALESCE(NULLIF(excluded.top_category, ''), device_hourly.top_category)
                    """,
                    dev_hourly_rows,
                )
            # Keep 24h raw high-res samples; permanent history lives in network_hourly & device_hourly.
            self._conn.execute("DELETE FROM network_samples WHERE ts < ?", (now - 86400,))
            self._conn.execute("DELETE FROM device_samples WHERE ts < ?", (now - 86400,))
            self._conn.commit()
            self._sample_writes += 1
            if self._sample_writes >= 150:
                self._sample_writes = 0
                self._conn.execute("PRAGMA wal_checkpoint(PASSIVE);")

    def checkpoint(self) -> None:
        with self._lock:
            # All user history (dns_visits, device_domains, presence_events, device_site_usage,
            # blocked_ads_log, network_hourly, device_hourly) is retained permanently locally.
            self._conn.execute("PRAGMA wal_checkpoint(PASSIVE);")

    def record_dns_visit(
        self,
        ts: float,
        mac: str,
        client_ip: str,
        domain: str,
        service: str,
        qtype: int = 1,
        blocked_reason: str = "",
    ) -> None:
        clean_mac = mac.replace("-", ":").upper().strip()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO dns_visits (ts, mac, client_ip, domain, service, qtype, blocked_reason)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (ts, clean_mac, client_ip, domain, service, qtype, blocked_reason or ""),
            )
            self._conn.commit()

    def get_dns_visits(
        self,
        mac: str | None = None,
        minutes: int = 1440,
        limit: int = 200,
        search: str = "",
        hide_noise: bool = False,
        blocked_only: bool = False,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if minutes > 0:
            cutoff = time.time() - (minutes * 60)
            clauses.append("ts >= ?")
            params.append(cutoff)

        if mac and mac.strip():
            clauses.append("mac = ?")
            params.append(mac.replace("-", ":").upper().strip())

        if search and search.strip():
            like = f"%{search.strip()}%"
            clauses.append("(domain LIKE ? OR service LIKE ? OR client_ip LIKE ? OR COALESCE(blocked_reason, '') LIKE ?)")
            params.extend([like, like, like, like])

        if blocked_only:
            clauses.append("COALESCE(blocked_reason, '') != ''")
        elif hide_noise:
            noise_patterns = (
                "%events.data.microsoft.com%",
                "%settings-win.data.microsoft.com%",
                "%connectivitycheck.%",
                "%discovery.steamserver.net%",
                "%msftconnecttest.%",
                "%msftncsi.%",
                "%push.apple.com%",
                "%time.apple.com%",
                "%metrics.%",
                "%telemetry.%",
                "%otel.%",
                "%ocsp.%",
                "%crl.%",
                "%pki.goog%",
                "%lencr.org%",
                "%app-measurement.com%",
                "%firebaselogging%",
                "%crashlytics%",
                "%netseer-ipaddr-assoc%",
                "%logs.netflix.com%",
                "stun.%",
                "%.stun.%",
                "%_dns.resolver.arpa%",
                "%in-addr.arpa%",
                "%ip6.arpa%",
                "%fastly-edge.com%",
                "%csp.withgoogle.com%",
                "%tunnel.googlezip.net%",
                "%adtrafficquality.google%",
                "%.pool.ntp.org%",
                "%.invalid",
                "%.example",
                "%config.edge.skype.com%",
                "%easylist-downloads.adblockplus.org%",
                "%dynatrace.com%",
                "%launchdarkly.com%",
                "%glpals.com%",
                "%adblockplus.org%",
                "%mcp.netlify.com%",
                "%catalog.gamepass.com%",
                "%auth.xboxlive.com%",
                "%title.mgt.xboxlive.com%",
                "%xboxservices.com%",
                "%steamconnecttest.com%",
                "%rog-live-service.asus.com%",
                "%nvidia.com%",
                "%footprintdns.com%",
                "%microsoftaik.azure.net%",
                "%exp-tas.com%",
                "%msedge.net%",
                "%pndsn.com%",
                "%pubnub.com%",
                "%moloco.com%",
                "%appcenter.ms%",
                "%dengage.com%",
                "%storyly.io%",
                "%malliq-api.com%",
                "%efilli.com%",
                "%privacy-mgmt.com%",
                "%perimeterx.net%",
                "%game-mode.net%",
                "%sbixby.com%",
                "%bixbyllm.com%",
                "%hiyaapi.com%",
                "%ichnaea.netflix.com%",
                "%customerevents.netflix.com%",
                "%awsglobalaccelerator.com%",
            )
            noise_sql = " AND ".join("domain NOT LIKE ?" for _ in noise_patterns)
            clauses.append(f"(COALESCE(blocked_reason, '') != '' OR ({noise_sql}))")
            params.extend(noise_patterns)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
            SELECT ts, mac, client_ip, domain, service, qtype, COALESCE(blocked_reason, '') AS blocked_reason
            FROM dns_visits
            {where_sql}
            ORDER BY ts DESC
            LIMIT ?
        """
        params.append(max(1, min(limit, 500)))
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
            return [dict(r) for r in rows]

    def record_device_domain(self, mac: str, domain: str, service: str, ts: float) -> None:
        clean_mac = mac.replace("-", ":").upper().strip()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO device_domains (mac, domain, service, hit_count, first_seen, last_seen)
                VALUES (?, ?, ?, 1, ?, ?)
                ON CONFLICT(mac, domain) DO UPDATE SET
                    service = excluded.service,
                    hit_count = device_domains.hit_count + 1,
                    last_seen = excluded.last_seen
                """,
                (clean_mac, domain, service, ts, ts),
            )
            self._conn.commit()

    def get_device_domains(self, mac: str, limit: int = 50) -> list[dict[str, Any]]:
        clean_mac = mac.replace("-", ":").upper().strip()
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT domain, service, hit_count, first_seen, last_seen
                FROM device_domains
                WHERE mac = ?
                ORDER BY last_seen DESC, hit_count DESC
                LIMIT ?
                """,
                (clean_mac, limit),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_top_service_per_mac(self) -> dict[str, str]:
        cutoff = time.time() - 3600
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT mac, service
                FROM device_domains
                WHERE last_seen >= ?
                ORDER BY last_seen ASC
                """,
                (cutoff,),
            ).fetchall()
            return {r["mac"]: r["service"] for r in rows}

    def rekey_ip_to_mac(self, client_ip: str, mac: str) -> int:
        """Merge orphaned IP:<ip> DNS rows into the resolved device MAC."""
        if not client_ip or not mac:
            return 0
        ip_key = f"IP:{client_ip}"
        clean_mac = mac.replace("-", ":").upper().strip()
        with self._lock:
            has_visits = self._conn.execute(
                "SELECT 1 FROM dns_visits WHERE mac = ? LIMIT 1", (ip_key,)
            ).fetchone()
            has_doms = self._conn.execute(
                "SELECT 1 FROM device_domains WHERE mac = ? LIMIT 1", (ip_key,)
            ).fetchone()
            has_ads = self._conn.execute(
                "SELECT 1 FROM blocked_ads_log WHERE mac = ? LIMIT 1", (ip_key,)
            ).fetchone()
            if not has_visits and not has_doms and not has_ads:
                return 0
            cur = self._conn.execute(
                "UPDATE dns_visits SET mac = ? WHERE mac = ?",
                (clean_mac, ip_key),
            )
            updated = cur.rowcount
            if has_ads:
                self._conn.execute(
                    "UPDATE blocked_ads_log SET mac = ? WHERE mac = ?",
                    (clean_mac, ip_key),
                )
            self._conn.execute(
                """
                INSERT INTO device_domains (mac, domain, service, hit_count, first_seen, last_seen)
                SELECT ?, domain, service, hit_count, first_seen, last_seen
                FROM device_domains
                WHERE mac = ?
                ON CONFLICT(mac, domain) DO UPDATE SET
                    hit_count = device_domains.hit_count + excluded.hit_count,
                    first_seen = MIN(device_domains.first_seen, excluded.first_seen),
                    last_seen = MAX(device_domains.last_seen, excluded.last_seen)
                """,
                (clean_mac, ip_key),
            )
            self._conn.execute("DELETE FROM device_domains WHERE mac = ?", (ip_key,))
            self._conn.commit()
            return updated

    def get_recent_dns_summary_per_mac(self, minutes: int = 60) -> dict[str, dict[str, int]]:
        """Return {mac: {'total': int, 'real': int}} for recent DNS visits."""
        cutoff = time.time() - (max(1, minutes) * 60)
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT
                    mac,
                    COUNT(*) AS total,
                    SUM(
                        CASE
                            WHEN domain = 'www.google.com'
                              OR domain = 'dns.google'
                              OR domain LIKE 'connectivitycheck.%'
                              OR domain LIKE 'msftconnecttest.%'
                              OR domain LIKE 'msftncsi.%'
                              OR domain LIKE '%.arpa'
                              OR domain LIKE 'stun.%'
                            THEN 0
                            ELSE 1
                        END
                    ) AS real_cnt
                FROM dns_visits
                WHERE ts >= ?
                GROUP BY mac
                """,
                (cutoff,),
            ).fetchall()
            return {
                r["mac"]: {"total": int(r["total"] or 0), "real": int(r["real_cnt"] or 0)}
                for r in rows
            }

    def get_recent_network_samples(self, minutes: int = 15) -> list[dict[str, Any]]:
        cutoff = time.time() - (minutes * 60)
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM network_samples WHERE ts >= ? ORDER BY ts ASC",
                (cutoff,),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_device_history(self, mac: str, minutes: int = 30) -> list[dict[str, Any]]:
        clean_mac = mac.replace("-", ":").upper().strip()
        cutoff = time.time() - (minutes * 60)
        with self._lock:
            rows = self._conn.execute(
                "SELECT ts, dl_bps, ul_bps FROM device_samples WHERE mac = ? AND ts >= ? ORDER BY ts ASC",
                (clean_mac, cutoff),
            ).fetchall()
            return [dict(r) for r in rows]

    def record_presence_event(self, ts: float, mac: str, event: str, band: str = "", ip: str = "") -> None:
        clean_mac = mac.replace("-", ":").upper().strip()
        with self._lock:
            self._conn.execute(
                "INSERT INTO presence_events (ts, mac, event, band, ip) VALUES (?, ?, ?, ?, ?)",
                (ts, clean_mac, event, band, ip),
            )
            self._conn.commit()

    def has_recent_presence(self, mac: str, hours: int = 24) -> bool:
        clean_mac = mac.replace("-", ":").upper().strip()
        cutoff = time.time() - (max(1, hours) * 3600)
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM presence_events WHERE mac = ? AND ts >= ? LIMIT 1",
                (clean_mac, cutoff),
            ).fetchone()
            return row is not None

    def get_presence_timeline(
        self,
        mac: str,
        hours: int = 24,
        is_online_now: bool = False,
        current_band: str = "",
        connected_since: float | None = None,
    ) -> dict[str, Any]:
        clean_mac = mac.replace("-", ":").upper().strip()
        now = time.time()
        window_sec = max(1, hours) * 3600.0
        start = now - window_sec

        with self._lock:
            prior = self._conn.execute(
                "SELECT event, band FROM presence_events WHERE mac = ? AND ts < ? ORDER BY ts DESC LIMIT 1",
                (clean_mac, start),
            ).fetchone()
            events = self._conn.execute(
                "SELECT ts, event, band FROM presence_events WHERE mac = ? AND ts >= ? AND ts <= ? ORDER BY ts ASC",
                (clean_mac, start, now),
            ).fetchall()

        segments: list[dict[str, Any]] = []
        disconnects = 0
        band_switches = 0

        if not events and prior is None:
            if is_online_now and connected_since and connected_since > start and connected_since < now:
                segments.append({"start_ts": start, "end_ts": connected_since, "state": "offline"})
                segments.append({"start_ts": connected_since, "end_ts": now, "state": current_band or "2.4GHz"})
            elif is_online_now:
                segments.append({"start_ts": start, "end_ts": now, "state": current_band or "2.4GHz"})
            else:
                segments.append({"start_ts": start, "end_ts": now, "state": "offline"})
        else:
            if prior is not None:
                cur_state = "offline" if prior["event"] == "offline" else (prior["band"] or current_band or "2.4GHz")
            else:
                cur_state = "offline"
            cursor = start
            for ev in events:
                ev_ts = float(ev["ts"])
                if ev_ts > cursor:
                    segments.append({"start_ts": cursor, "end_ts": ev_ts, "state": cur_state})
                ev_type = ev["event"]
                ev_band = ev["band"] or current_band or "2.4GHz"
                next_state = "offline" if ev_type == "offline" else ev_band
                if ev_type == "offline" and cur_state != "offline":
                    disconnects += 1
                elif ev_type == "band_change" and cur_state != "offline" and cur_state != next_state:
                    band_switches += 1
                cur_state = next_state
                cursor = ev_ts
            if now > cursor:
                final_state = "offline" if not is_online_now and cur_state == "offline" else (
                    (current_band or cur_state) if is_online_now else "offline"
                )
                segments.append({"start_ts": cursor, "end_ts": now, "state": final_state})

        # Merge adjacent segments with identical state and compute percentages
        merged: list[dict[str, Any]] = []
        for seg in segments:
            if seg["end_ts"] <= seg["start_ts"]:
                continue
            if merged and merged[-1]["state"] == seg["state"]:
                merged[-1]["end_ts"] = seg["end_ts"]
            else:
                merged.append(dict(seg))

        online_sec = 0.0
        for seg in merged:
            dur = seg["end_ts"] - seg["start_ts"]
            seg["pct"] = round((dur / window_sec) * 100.0, 2)
            if seg["state"] != "offline":
                online_sec += dur

        return {
            "window_start": start,
            "window_end": now,
            "online_pct": round((online_sec / window_sec) * 100.0, 1),
            "disconnects": disconnects,
            "band_switches": band_switches,
            "segments": merged,
        }

    def get_household_domains(self, hours: int = 24, limit: int = 400) -> list[dict[str, Any]]:
        cutoff = time.time() - (max(1, hours) * 3600)
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT domain, service, SUM(hit_count) AS hit_count
                FROM device_domains
                WHERE last_seen >= ?
                GROUP BY domain, service
                ORDER BY hit_count DESC
                LIMIT ?
                """,
                (cutoff, limit),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_recent_visits_for_seed(self, minutes: int = 5) -> list[dict[str, Any]]:
        cutoff = time.time() - (max(1, minutes) * 60)
        with self._lock:
            rows = self._conn.execute(
                "SELECT ts, mac, domain, service FROM dns_visits WHERE ts >= ? ORDER BY ts ASC",
                (cutoff,),
            ).fetchall()
            return [dict(r) for r in rows]

    def record_site_usage_batch(
        self,
        rows: list[tuple[str, str, str, str, str, float, float, float, float]],
    ) -> None:
        if not rows:
            return
        with self._lock:
            self._conn.executemany(
                """
                INSERT INTO device_site_usage (
                    mac, site, service, category, day, dl_bytes, ul_bytes, active_sec, last_seen
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(mac, site, day) DO UPDATE SET
                    service = excluded.service,
                    category = excluded.category,
                    dl_bytes = device_site_usage.dl_bytes + excluded.dl_bytes,
                    ul_bytes = device_site_usage.ul_bytes + excluded.ul_bytes,
                    active_sec = device_site_usage.active_sec + excluded.active_sec,
                    last_seen = MAX(device_site_usage.last_seen, excluded.last_seen)
                """,
                rows,
            )
            self._conn.commit()

    def get_device_site_usage(self, mac: str, days: int = 1, limit: int = 40) -> list[dict[str, Any]]:
        clean_mac = mac.replace("-", ":").upper().strip()
        if days > 0:
            start_day = (datetime.now() - timedelta(days=days - 1)).strftime("%Y-%m-%d")
            where_sql = "WHERE mac = ? AND day >= ?"
            params: tuple[Any, ...] = (clean_mac, start_day, limit)
        else:
            where_sql = "WHERE mac = ?"
            params = (clean_mac, limit)
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT
                    site,
                    MAX(service) AS service,
                    MAX(category) AS category,
                    SUM(dl_bytes) AS dl_bytes,
                    SUM(ul_bytes) AS ul_bytes,
                    SUM(active_sec) AS active_sec,
                    MAX(last_seen) AS last_seen
                FROM device_site_usage
                {where_sql}
                GROUP BY site
                ORDER BY (SUM(dl_bytes) + SUM(ul_bytes)) DESC
                LIMIT ?
                """,
                params,
            ).fetchall()
            return [dict(r) for r in rows]

    def set_dns_blocked(self, mac: str, ip: str, display_name: str, blocked: bool) -> None:
        clean_mac = mac.replace("-", ":").upper().strip()
        with self._lock:
            if not blocked:
                self._conn.execute("DELETE FROM blocked_devices WHERE mac = ?;", (clean_mac,))
            else:
                self._conn.execute(
                    """
                    INSERT INTO blocked_devices (mac, ip, display_name, dns_blocked, updated_at)
                    VALUES (?, ?, ?, 1, ?)
                    ON CONFLICT(mac) DO UPDATE SET
                        ip = COALESCE(NULLIF(excluded.ip, ''), blocked_devices.ip),
                        display_name = COALESCE(NULLIF(excluded.display_name, ''), blocked_devices.display_name),
                        dns_blocked = 1,
                        updated_at = excluded.updated_at
                    """,
                    (clean_mac, ip or "", display_name or clean_mac, time.time()),
                )
            self._conn.commit()

    def get_dns_blocked_devices(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT mac, ip, display_name, dns_blocked, updated_at FROM blocked_devices WHERE dns_blocked = 1 ORDER BY updated_at DESC;"
            ).fetchall()
            return [dict(r) for r in rows]

    def get_shield_setting(self, key: str, default: str = "") -> str:
        with self._lock:
            row = self._conn.execute(
                "SELECT value FROM dns_shield_settings WHERE key = ?;",
                (key,),
            ).fetchone()
            return str(row["value"]) if row else default

    def set_shield_setting(self, key: str, value: str) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO dns_shield_settings (key, value) VALUES (?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value
                """,
                (key, value),
            )
            self._conn.commit()

    def get_all_custom_rules(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT scope, domain, action, created_at FROM dns_custom_rules ORDER BY created_at DESC;"
            ).fetchall()
            return [dict(r) for r in rows]

    def add_custom_rule(self, scope: str, domain: str, action: str) -> None:
        norm_scope = "global" if scope.lower() == "global" else scope.replace("-", ":").upper().strip()
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO dns_custom_rules (scope, domain, action, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (norm_scope, domain.lower().strip("."), action.lower().strip(), time.time()),
            )
            self._conn.commit()

    def remove_custom_rule(self, scope: str, domain: str, action: str) -> None:
        norm_scope = "global" if scope.lower() == "global" else scope.replace("-", ":").upper().strip()
        with self._lock:
            self._conn.execute(
                "DELETE FROM dns_custom_rules WHERE scope = ? AND domain = ? AND action = ?;",
                (norm_scope, domain.lower().strip("."), action.lower().strip()),
            )
            self._conn.commit()

    def get_all_device_rules(self) -> dict[str, dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT mac, blocked_apps, adblock_bypass, COALESCE(block_trackers, 0) AS block_trackers, updated_at FROM dns_device_rules;"
            ).fetchall()
        out: dict[str, dict[str, Any]] = {}
        for r in rows:
            try:
                apps = json.loads(r["blocked_apps"] or "[]")
            except Exception:
                apps = []
            out[r["mac"]] = {
                "mac": r["mac"],
                "blocked_apps": [str(a) for a in apps],
                "adblock_bypass": bool(r["adblock_bypass"]),
                "block_trackers": bool(r["block_trackers"]),
                "updated_at": float(r["updated_at"]),
            }
        return out

    def set_device_rules(
        self,
        mac: str,
        blocked_apps: list[str],
        adblock_bypass: bool,
        block_trackers: bool = False,
    ) -> None:
        clean_mac = mac.replace("-", ":").upper().strip()
        with self._lock:
            if not blocked_apps and not adblock_bypass and not block_trackers:
                self._conn.execute("DELETE FROM dns_device_rules WHERE mac = ?;", (clean_mac,))
            else:
                self._conn.execute(
                    """
                    INSERT INTO dns_device_rules (mac, blocked_apps, adblock_bypass, block_trackers, updated_at)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(mac) DO UPDATE SET
                        blocked_apps = excluded.blocked_apps,
                        adblock_bypass = excluded.adblock_bypass,
                        block_trackers = excluded.block_trackers,
                        updated_at = excluded.updated_at
                    """,
                    (
                        clean_mac,
                        json.dumps(blocked_apps),
                        1 if adblock_bypass else 0,
                        1 if block_trackers else 0,
                        time.time(),
                    ),
                )
            self._conn.commit()

    def record_blocked_ad(
        self,
        ts: float,
        mac: str,
        client_ip: str,
        device_name: str,
        ad_domain: str,
        ad_network: str,
        blocked_reason: str = "Blocked (Ad)",
        context_site: str = "",
        context_service: str = "",
        qtype: int = 1,
    ) -> None:
        clean_mac = mac.replace("-", ":").upper().strip()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO blocked_ads_log (
                    ts, mac, client_ip, device_name, ad_domain, ad_network,
                    blocked_reason, context_site, context_service, qtype
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts,
                    clean_mac,
                    client_ip,
                    device_name or client_ip,
                    ad_domain,
                    ad_network or "",
                    blocked_reason or "Blocked (Ad)",
                    context_site or "",
                    context_service or "",
                    qtype,
                ),
            )
            self._conn.commit()

    def _blocked_ads_where(self, mac: str | None, search: str) -> tuple[str, list[Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if mac and mac.strip():
            clauses.append("b.mac = ?")
            params.append(mac.replace("-", ":").upper().strip())
        if search and search.strip():
            like = f"%{search.strip()}%"
            clauses.append(
                "("
                "b.ad_domain LIKE ? OR b.ad_network LIKE ? OR b.context_site LIKE ? "
                "OR b.context_service LIKE ? OR b.client_ip LIKE ? OR b.device_name LIKE ? "
                "OR COALESCE(d.nickname, '') LIKE ? OR COALESCE(d.hostname, '') LIKE ?"
                ")"
            )
            params.extend([like, like, like, like, like, like, like, like])
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        return where_sql, params

    def get_blocked_ads(
        self,
        mac: str | None = None,
        search: str = "",
        limit: int = 100,
        offset: int = 0,
    ) -> dict[str, Any]:
        clamped_limit = max(1, min(limit, 500))
        clamped_offset = max(0, offset)
        where_sql, params = self._blocked_ads_where(mac, search)
        base_join = "FROM blocked_ads_log b LEFT JOIN devices d ON d.mac = b.mac"
        with self._lock:
            all_time_row = self._conn.execute("SELECT COUNT(*) AS cnt FROM blocked_ads_log;").fetchone()
            all_time_total = int(all_time_row["cnt"] or 0) if all_time_row else 0

            total_row = self._conn.execute(
                f"SELECT COUNT(*) AS cnt {base_join} {where_sql}",
                params,
            ).fetchone()
            total = int(total_row["cnt"] or 0) if total_row else 0

            rows = self._conn.execute(
                f"""
                SELECT
                    b.id, b.ts, b.mac, b.client_ip,
                    COALESCE(NULLIF(d.nickname, ''), NULLIF(d.hostname, ''), NULLIF(b.device_name, ''), b.client_ip) AS device_name,
                    b.ad_domain, b.ad_network, b.blocked_reason,
                    b.context_site, b.context_service, b.qtype
                {base_join}
                {where_sql}
                ORDER BY b.ts DESC, b.id DESC
                LIMIT ? OFFSET ?
                """,
                [*params, clamped_limit, clamped_offset],
            ).fetchall()

            net_rows = self._conn.execute(
                f"""
                SELECT COALESCE(NULLIF(b.ad_network, ''), b.ad_domain) AS label, COUNT(*) AS cnt
                {base_join}
                {where_sql}
                GROUP BY label
                ORDER BY cnt DESC
                LIMIT 5
                """,
                params,
            ).fetchall()

            ctx_where = f"{where_sql} {'AND' if where_sql else 'WHERE'} (b.context_site != '' OR (b.context_service != '' AND b.context_service != 'Background / Idle'))"
            ctx_rows = self._conn.execute(
                f"""
                SELECT COALESCE(NULLIF(b.context_service, ''), b.context_site) AS label, COUNT(*) AS cnt
                {base_join}
                {ctx_where}
                GROUP BY label
                ORDER BY cnt DESC
                LIMIT 5
                """,
                params,
            ).fetchall()

            dev_rows = self._conn.execute(
                """
                SELECT
                    b.mac,
                    COALESCE(NULLIF(d.nickname, ''), NULLIF(d.hostname, ''), MAX(NULLIF(b.device_name, '')), MAX(b.client_ip), b.mac) AS name,
                    MAX(b.ts) AS last_ts
                FROM blocked_ads_log b
                LEFT JOIN devices d ON d.mac = b.mac
                GROUP BY b.mac
                ORDER BY last_ts DESC
                """
            ).fetchall()

        return {
            "total": total,
            "all_time_total": all_time_total,
            "limit": clamped_limit,
            "offset": clamped_offset,
            "rows": [dict(r) for r in rows],
            "top_ad_networks": [{"label": str(r["label"]), "count": int(r["cnt"] or 0)} for r in net_rows],
            "top_context_sites": [{"label": str(r["label"]), "count": int(r["cnt"] or 0)} for r in ctx_rows],
            "known_devices": [{"mac": str(r["mac"]), "name": str(r["name"])} for r in dev_rows],
        }

    def get_all_blocked_ads_for_export(
        self,
        mac: str | None = None,
        search: str = "",
    ) -> list[dict[str, Any]]:
        where_sql, params = self._blocked_ads_where(mac, search)
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT
                    b.id, b.ts, b.mac, b.client_ip,
                    COALESCE(NULLIF(d.nickname, ''), NULLIF(d.hostname, ''), NULLIF(b.device_name, ''), b.client_ip) AS device_name,
                    b.ad_domain, b.ad_network, b.blocked_reason,
                    b.context_site, b.context_service, b.qtype
                FROM blocked_ads_log b
                LEFT JOIN devices d ON d.mac = b.mac
                {where_sql}
                ORDER BY b.ts DESC, b.id DESC
                """,
                params,
            ).fetchall()
        return [dict(r) for r in rows]

    def get_blocked_counts_today(self) -> dict[str, int]:
        now_dt = datetime.now()
        midnight = now_dt.replace(hour=0, minute=0, second=0, microsecond=0).timestamp()
        with self._lock:
            ads_today_row = self._conn.execute(
                "SELECT COUNT(*) AS cnt FROM blocked_ads_log WHERE ts >= ?;",
                (midnight,),
            ).fetchone()
            ads_all_row = self._conn.execute(
                "SELECT COUNT(*) AS cnt FROM blocked_ads_log;"
            ).fetchone()
            apps_row = self._conn.execute(
                """
                SELECT COUNT(*) AS cnt
                FROM dns_visits
                WHERE ts >= ? AND COALESCE(blocked_reason, '') != ''
                  AND blocked_reason NOT IN ('Blocked (Ad)', 'Blocked (Tracker)')
                """,
                (midnight,),
            ).fetchone()
        ads_today = int(ads_today_row["cnt"] or 0) if ads_today_row else 0
        ads_all_time = int(ads_all_row["cnt"] or 0) if ads_all_row else 0
        apps_today = int(apps_row["cnt"] or 0) if apps_row else 0
        return {
            "ads_today": ads_today,
            "ads_all_time": ads_all_time,
            "apps_today": apps_today,
            "total_today": ads_today + apps_today,
        }

    def get_spy_o_meter_rows(self, hours: int = 24) -> list[dict[str, Any]]:
        """Return per-(mac, domain) DNS query & tracker-block counts for Spy-O-Meter grading."""
        with self._lock:
            if hours > 0:
                cutoff = time.time() - (hours * 3600.0)
                rows = self._conn.execute(
                    """
                    SELECT
                        mac,
                        domain,
                        COUNT(*) AS total_hits,
                        SUM(CASE WHEN COALESCE(blocked_reason, '') != '' THEN 1 ELSE 0 END) AS blocked_hits,
                        SUM(CASE WHEN blocked_reason IN ('Blocked (Ad)', 'Blocked (Tracker)') THEN 1 ELSE 0 END) AS tracker_blocked_hits
                    FROM dns_visits
                    WHERE ts >= ?
                    GROUP BY mac, domain
                    """,
                    (cutoff,),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    """
                    SELECT
                        mac,
                        domain,
                        COUNT(*) AS total_hits,
                        SUM(CASE WHEN COALESCE(blocked_reason, '') != '' THEN 1 ELSE 0 END) AS blocked_hits,
                        SUM(CASE WHEN blocked_reason IN ('Blocked (Ad)', 'Blocked (Tracker)') THEN 1 ELSE 0 END) AS tracker_blocked_hits
                    FROM dns_visits
                    GROUP BY mac, domain
                    """
                ).fetchall()
        return [dict(r) for r in rows]

    def set_bandwidth_cap(
        self,
        mac: str,
        ip: str,
        display_name: str,
        down_kbps: int,
        up_kbps: int,
        precedence: int = 5,
    ) -> None:
        clean_mac = mac.replace("-", ":").upper().strip()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO device_bandwidth_caps (
                    mac, ip, display_name, down_kbps, up_kbps, precedence, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(mac) DO UPDATE SET
                    ip = COALESCE(NULLIF(excluded.ip, ''), device_bandwidth_caps.ip),
                    display_name = COALESCE(NULLIF(excluded.display_name, ''), device_bandwidth_caps.display_name),
                    down_kbps = excluded.down_kbps,
                    up_kbps = excluded.up_kbps,
                    precedence = excluded.precedence,
                    updated_at = excluded.updated_at
                """,
                (
                    clean_mac,
                    ip or "",
                    display_name or clean_mac,
                    int(down_kbps),
                    int(up_kbps),
                    max(1, min(8, int(precedence))),
                    time.time(),
                ),
            )
            self._conn.commit()

    def remove_bandwidth_cap(self, mac: str) -> None:
        clean_mac = mac.replace("-", ":").upper().strip()
        with self._lock:
            self._conn.execute("DELETE FROM device_bandwidth_caps WHERE mac = ?;", (clean_mac,))
            self._conn.commit()

    def get_bandwidth_caps(self) -> dict[str, dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT mac, ip, display_name, down_kbps, up_kbps, precedence, updated_at
                FROM device_bandwidth_caps
                ORDER BY updated_at DESC
                """
            ).fetchall()
        return {
            str(r["mac"]): {
                "mac": str(r["mac"]),
                "ip": str(r["ip"] or ""),
                "display_name": str(r["display_name"] or r["mac"]),
                "down_kbps": int(r["down_kbps"]),
                "up_kbps": int(r["up_kbps"]),
                "precedence": int(r["precedence"] or 5),
                "updated_at": float(r["updated_at"]),
            }
            for r in rows
        }

    def get_storage_stats(self) -> dict[str, Any]:
        counts: dict[str, int] = {}
        oldest_candidates: list[float] = []
        with self._lock:
            for tbl in (
                "network_hourly",
                "device_hourly",
                "device_site_usage",
                "dns_visits",
                "presence_events",
                "blocked_ads_log",
                "devices",
            ):
                row = self._conn.execute(f"SELECT COUNT(*) AS cnt FROM {tbl};").fetchone()
                counts[tbl] = int(row["cnt"] or 0) if row else 0
            for sql in (
                "SELECT MIN(hour_ts) AS m FROM network_hourly",
                "SELECT MIN(ts) AS m FROM dns_visits",
                "SELECT MIN(first_seen) AS m FROM devices",
            ):
                r = self._conn.execute(sql).fetchone()
                if r and r["m"] is not None:
                    oldest_candidates.append(float(r["m"]))
        try:
            db_size = int(self.db_path.stat().st_size)
        except OSError:
            db_size = 0
        return {
            "db_path": str(self.db_path),
            "db_size_bytes": db_size,
            "permanent_mode": True,
            "oldest_ts": min(oldest_candidates) if oldest_candidates else None,
            "counts": counts,
        }

    def get_local_dns_records(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT hostname, ip, label, created_at FROM local_dns_records ORDER BY hostname ASC;"
            ).fetchall()
            return [dict(r) for r in rows]

    def upsert_local_dns_record(self, hostname: str, ip: str, label: str = "") -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO local_dns_records (hostname, ip, label, created_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(hostname) DO UPDATE SET
                    ip = excluded.ip,
                    label = excluded.label
                """,
                (hostname.lower().strip("."), ip.strip(), (label or "").strip(), time.time()),
            )
            self._conn.commit()

    def delete_local_dns_record(self, hostname: str) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM local_dns_records WHERE hostname = ?;",
                (hostname.lower().strip("."),),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def close(self) -> None:
        with self._lock:
            self._conn.close()
