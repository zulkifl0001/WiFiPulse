"""Lightweight configuration loader reading .env and environment variables."""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from pathlib import Path

from local_telemetry import detect_default_gateway

IS_FROZEN = bool(getattr(sys, "frozen", False))
BASE_DIR = Path(__file__).resolve().parent
ASSET_DIR = Path(getattr(sys, "_MEIPASS", BASE_DIR))


def _resolve_data_dir() -> Path:
    if not IS_FROZEN:
        return BASE_DIR
    if sys.platform == "win32":
        root = Path(os.environ.get("LOCALAPPDATA", str(Path.home())))
    elif sys.platform == "darwin":
        root = Path.home() / "Library" / "Application Support"
    else:
        root = Path.home() / ".local" / "share"
    d = root / "WiFiPulse"
    d.mkdir(parents=True, exist_ok=True)
    return d


DATA_DIR = _resolve_data_dir()


def _load_dotenv(env_path: Path) -> None:
    if not env_path.exists():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip().strip('"').strip("'")
        os.environ.setdefault(key, val)


if (DATA_DIR / ".env").exists():
    _load_dotenv(DATA_DIR / ".env")
else:
    _load_dotenv(BASE_DIR / ".env")

_raw_host = os.environ.get("ROUTER_HOST", "auto").strip()
_resolved_host = detect_default_gateway()[0] if (not _raw_host or _raw_host.lower() == "auto") else _raw_host


@dataclass(frozen=True)
class Settings:
    router_mode: str = os.environ.get("ROUTER_MODE", "auto").strip().lower()
    router_host: str = _resolved_host
    router_user: str = os.environ.get("ROUTER_USER", "admin")
    router_pass: str = os.environ.get("ROUTER_PASS", "")
    poll_interval_sec: float = float(os.environ.get("POLL_INTERVAL_SEC", "2.0"))
    port: int = int(os.environ.get("PORT", "8765"))
    auto_enable_traffic_monitor: bool = os.environ.get("AUTO_ENABLE_TRAFFIC_MONITOR", "1") == "1"
    dns_enabled: bool = os.environ.get("DNS_ENABLED", "1") == "1"
    dns_bind_ip: str = os.environ.get("DNS_BIND_IP", "auto")
    dns_port: int = int(os.environ.get("DNS_PORT", "53"))
    dns_upstreams: tuple[str, ...] = tuple(
        u.strip() for u in os.environ.get("DNS_UPSTREAMS", "8.8.8.8,1.1.1.1").split(",") if u.strip()
    )
    demo_mode: bool = os.environ.get("DEMO_MODE", "0") == "1"
    db_path: Path = DATA_DIR / "wifi_monitor.db"


settings = Settings()
