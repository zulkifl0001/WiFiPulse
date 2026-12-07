"""SQLite persistence layer for WiFi Pulse (WAL mode)."""

from __future__ import annotations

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
    ) -> None:
        now = network_sample["ts"]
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
            if device_samples:
                self._conn.executemany(
                    "INSERT OR REPLACE INTO device_samples (ts, mac, dl_bps, ul_bps) VALUES (?, ?, ?, ?)",
                    device_samples,
                )
            # Prune old samples (24h network, 2h per-device)
            self._conn.execute("DELETE FROM network_samples WHERE ts < ?", (now - 86400,))
            self._conn.execute("DELETE FROM device_samples WHERE ts < ?", (now - 7200,))
            self._conn.commit()
            self._sample_writes += 1
            if self._sample_writes >= 150:
                self._sample_writes = 0
                self._conn.execute("PRAGMA wal_checkpoint(PASSIVE);")

    def checkpoint(self) -> None:
        with self._lock:
            now = time.time()
            cutoff = now - 86400
            self._conn.execute("DELETE FROM device_domains WHERE last_seen < ?", (cutoff,))
            self._conn.execute("DELETE FROM dns_visits WHERE ts < ?", (cutoff,))
            self._conn.execute("DELETE FROM presence_events WHERE ts < ?", (now - 7 * 86400,))
            cutoff_day = (datetime.now() - timedelta(days=30)).strftime("%Y-%m-%d")
            self._conn.execute("DELETE FROM device_site_usage WHERE day < ?", (cutoff_day,))
            self._conn.commit()
            self._conn.execute("PRAGMA wal_checkpoint(PASSIVE);")

    def record_dns_visit(
        self,
        ts: float,
        mac: str,
        client_ip: str,
        domain: str,
        service: str,
        qtype: int = 1,
    ) -> None:
        clean_mac = mac.replace("-", ":").upper().strip()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO dns_visits (ts, mac, client_ip, domain, service, qtype)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (ts, clean_mac, client_ip, domain, service, qtype),
            )
            self._conn.commit()

    def get_dns_visits(
        self,
        mac: str | None = None,
        minutes: int = 1440,
        limit: int = 200,
        search: str = "",
        hide_noise: bool = False,
    ) -> list[dict[str, Any]]:
        cutoff = time.time() - (max(1, minutes) * 60)
        clauses = ["ts >= ?"]
        params: list[Any] = [cutoff]

        if mac and mac.strip():
            clauses.append("mac = ?")
            params.append(mac.replace("-", ":").upper().strip())

        if search and search.strip():
            like = f"%{search.strip()}%"
            clauses.append("(domain LIKE ? OR service LIKE ? OR client_ip LIKE ?)")
            params.extend([like, like, like])

        if hide_noise:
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
            )
            for pat in noise_patterns:
                clauses.append("domain NOT LIKE ?")
                params.append(pat)

        sql = f"""
            SELECT ts, mac, client_ip, domain, service, qtype
            FROM dns_visits
            WHERE {' AND '.join(clauses)}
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
            if not has_visits and not has_doms:
                return 0
            cur = self._conn.execute(
                "UPDATE dns_visits SET mac = ? WHERE mac = ?",
                (clean_mac, ip_key),
            )
            updated = cur.rowcount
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
        start_day = (datetime.now() - timedelta(days=max(1, days) - 1)).strftime("%Y-%m-%d")
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT
                    site,
                    MAX(service) AS service,
                    MAX(category) AS category,
                    SUM(dl_bytes) AS dl_bytes,
                    SUM(ul_bytes) AS ul_bytes,
                    SUM(active_sec) AS active_sec,
                    MAX(last_seen) AS last_seen
                FROM device_site_usage
                WHERE mac = ? AND day >= ?
                GROUP BY site
                ORDER BY (SUM(dl_bytes) + SUM(ul_bytes)) DESC
                LIMIT ?
                """,
                (clean_mac, start_day, limit),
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

    def close(self) -> None:
        with self._lock:
            self._conn.close()
