"""FastAPI + WebSocket server for WiFi Pulse."""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import hmac
import sys
import time
import webbrowser
from contextlib import asynccontextmanager
from typing import Any, Callable

import uvicorn
from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from config import ASSET_DIR, settings
from db import MonitorDB
from demo_mode import DemoMonitor
from monitor import NetworkMonitor
from routers import ROUTER_BRANDS, RouterAdapter, connect_and_authenticate, create_router_adapter
from setup_helper import (
    auto_setup_all,
    check_windows_firewall_dns,
    fix_pc_dns,
    get_setup_status,
    is_admin,
    restore_pc_dns_if_modified,
    run_firewall_setup,
    save_router_config,
)

STATIC_DIR = ASSET_DIR / "static"


def _parse_cli_mode() -> str:
    if "--mode" in sys.argv:
        idx = sys.argv.index("--mode")
        if idx + 1 < len(sys.argv):
            return sys.argv[idx + 1].strip().lower()
    for arg in sys.argv:
        if arg.startswith("--mode="):
            return arg.split("=", 1)[1].strip().lower()
    return settings.router_mode


IS_DEMO_SERVER = settings.demo_mode or ("--demo" in sys.argv)
EFFECTIVE_MODE = _parse_cli_mode()

if IS_DEMO_SERVER:
    db = None
    router: RouterAdapter | None = None
    monitor: NetworkMonitor | DemoMonitor = DemoMonitor(poll_interval=settings.poll_interval_sec)
    demo_preview: DemoMonitor = monitor  # type: ignore[assignment]
else:
    db = MonitorDB(settings.db_path)
    router = create_router_adapter(
        EFFECTIVE_MODE,
        settings.router_host,
        settings.router_user,
        settings.router_pass,
    )
    monitor = NetworkMonitor(
        router=router,
        db=db,
        poll_interval=settings.poll_interval_sec,
        auto_enable_traffic_monitor=settings.auto_enable_traffic_monitor,
    )
    demo_preview = DemoMonitor(poll_interval=settings.poll_interval_sec)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    if not IS_DEMO_SERVER and sys.platform == "win32" and is_admin():
        try:
            fw = await asyncio.to_thread(check_windows_firewall_dns)
            if not fw.get("ready"):
                await asyncio.to_thread(run_firewall_setup)
        except Exception:
            pass
    await monitor.start()
    try:
        yield
    finally:
        await monitor.stop()
        if not IS_DEMO_SERVER:
            await asyncio.to_thread(restore_pc_dns_if_modified)


app = FastAPI(title="WiFi Pulse - Local Router Monitor", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.middleware("http")
async def no_cache_static_middleware(request: Request, call_next):
    response = await call_next(request)
    path = request.url.path
    if path == "/" or path.startswith("/static/"):
        response.headers["Cache-Control"] = "no-cache, must-revalidate"
    return response


_PIN_COOKIE_NAME = "wifipulse_pin_session"


def _is_loopback_host(host: str | None) -> bool:
    h = (host or "").strip().lower()
    return h in ("127.0.0.1", "::1", "localhost", "testclient")


def _sign_lan_cookie() -> str:
    secret = monitor.get_lan_session_secret().encode("utf-8")
    exp = str(int(time.time()) + 7 * 86400)
    sig = hmac.new(secret, exp.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{exp}.{sig}"


def _verify_lan_cookie(token: str | None) -> bool:
    if not token or "." not in token:
        return False
    exp_s, sig = token.split(".", 1)
    try:
        if int(exp_s) < int(time.time()):
            return False
    except ValueError:
        return False
    secret = monitor.get_lan_session_secret().encode("utf-8")
    expected = hmac.new(secret, exp_s.encode("ascii"), hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig, expected)


@app.middleware("http")
async def lan_access_middleware(request: Request, call_next):
    client_host = request.client.host if request.client else "127.0.0.1"
    if _is_loopback_host(client_host):
        return await call_next(request)

    cfg = monitor.get_lan_access_config()
    if not cfg.get("enabled"):
        return JSONResponse({"detail": "LAN Phone Access is disabled in WiFi Pulse."}, status_code=403)

    path = request.url.path
    if (
        path == "/"
        or path.startswith("/static/")
        or path in ("/api/lan-auth/status", "/api/lan-auth/login", "/api/lan-auth/logout")
    ):
        return await call_next(request)

    if _verify_lan_cookie(request.cookies.get(_PIN_COOKIE_NAME)):
        return await call_next(request)

    return JSONResponse({"detail": "PIN authentication required"}, status_code=401)


class NicknameBody(BaseModel):
    nickname: str = ""


class ToggleBody(BaseModel):
    enabled: bool


class LanDnsBody(BaseModel):
    mode: str | None = None
    enabled: bool | None = None


class FixDnsBody(BaseModel):
    refresh_devices: bool = False


class RouterSetupBody(BaseModel):
    router_mode: str = "auto"
    router_host: str = "auto"
    router_user: str = "admin"
    router_pass: str = ""


class DnsBlockBody(BaseModel):
    blocked: bool = True


class KickBody(BaseModel):
    duration_sec: int = 15


class AdblockToggleBody(BaseModel):
    enabled: bool = True


class CustomDnsRuleBody(BaseModel):
    scope: str = "global"
    domain: str
    action: str = "block"


class DeviceFilterRulesBody(BaseModel):
    blocked_apps: list[str] | None = None
    adblock_bypass: bool | None = None
    block_trackers: bool | None = None


class BandwidthCapBody(BaseModel):
    down_kbps: int = 5000
    up_kbps: int = 1000
    precedence: int = 5


class LanPinBody(BaseModel):
    pin: str = ""


class LanAccessBody(BaseModel):
    enabled: bool = False
    pin: str | None = None


class GuestWifiBody(BaseModel):
    enabled: bool = True
    ssid: str = ""
    password: str = ""
    down_kbps: int = 0
    up_kbps: int = 0
    isolate_clients: bool = True
    allow_lan: bool = False
    duration_min: int = 0


class LocalDomainBody(BaseModel):
    hostname: str
    ip: str = ""
    label: str = ""


_router_window_opener: Callable[[str], bool] | None = None


def set_router_window_opener(fn: Callable[[str], bool]) -> None:
    global _router_window_opener
    _router_window_opener = fn


@app.get("/")
async def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/api/state")
async def get_state() -> dict[str, Any]:
    state = dict(monitor.get_state())
    state["demo_server"] = IS_DEMO_SERVER
    return state


@app.get("/api/devices/{mac}/history")
async def get_device_history(mac: str, minutes: int = 30) -> dict[str, Any]:
    clamped = max(1, min(minutes, 120))
    if IS_DEMO_SERVER:
        samples = demo_preview.get_device_history(mac, minutes=clamped)
    else:
        assert db is not None
        samples = db.get_device_history(mac, minutes=clamped)
    return {"mac": mac.upper(), "samples": samples}


@app.get("/api/devices/{mac}/activity")
async def get_device_activity(mac: str) -> dict[str, Any]:
    return await asyncio.to_thread(monitor.get_device_activity, mac)


@app.get("/api/devices/{mac}/usage")
async def get_device_usage(mac: str, range: str = "today") -> dict[str, Any]:
    return await asyncio.to_thread(monitor.get_device_site_usage, mac, range)


@app.get("/api/dns/feed")
async def get_dns_feed(limit: int = 80) -> dict[str, Any]:
    clamped = max(1, min(limit, 200))
    if isinstance(monitor, NetworkMonitor):
        return monitor.get_dns_feed(limit=clamped)
    return demo_preview.get_device_visits(limit=clamped)


@app.get("/api/visits")
async def get_visits(
    mac: str = "",
    minutes: int = 1440,
    limit: int = 200,
    q: str = "",
    hide_noise: int = 0,
    clean_sites: int = 0,
    blocked_only: int = 0,
) -> dict[str, Any]:
    clamped_min = 0 if minutes <= 0 else max(1, min(minutes, 525600))
    clamped_lim = max(1, min(limit, 500))
    return await asyncio.to_thread(
        monitor.get_device_visits,
        mac or None,
        clamped_min,
        clamped_lim,
        q,
        bool(hide_noise),
        bool(clean_sites),
        bool(blocked_only),
    )


@app.get("/api/local/connections")
async def get_local_connections() -> dict[str, Any]:
    conns = await asyncio.to_thread(monitor.get_local_connections)
    return {"connections": conns}


@app.get("/api/setup/status")
async def get_setup_wizard_status() -> dict[str, Any]:
    return await asyncio.to_thread(get_setup_status, monitor, IS_DEMO_SERVER)


@app.post("/api/setup/firewall")
async def post_setup_firewall() -> dict[str, Any]:
    if IS_DEMO_SERVER:
        raise HTTPException(status_code=400, detail="Not available in Demo Mode")
    res = await asyncio.to_thread(run_firewall_setup)
    res["status"] = await asyncio.to_thread(get_setup_status, monitor, False)
    return res


@app.post("/api/setup/pc-dns")
async def post_setup_pc_dns() -> dict[str, Any]:
    if IS_DEMO_SERVER:
        raise HTTPException(status_code=400, detail="Not available in Demo Mode")
    res = await asyncio.to_thread(fix_pc_dns)
    res["status"] = await asyncio.to_thread(get_setup_status, monitor, False)
    return res


@app.post("/api/setup/auto")
async def post_setup_auto() -> dict[str, Any]:
    if IS_DEMO_SERVER:
        raise HTTPException(status_code=400, detail="Not available in Demo Mode")
    return await asyncio.to_thread(auto_setup_all, monitor)


@app.post("/api/setup/router")
async def post_setup_router(body: RouterSetupBody) -> dict[str, Any]:
    if IS_DEMO_SERVER:
        raise HTTPException(status_code=400, detail="Not available in Demo Mode")
    try:
        return await asyncio.to_thread(
            save_router_config,
            body.router_mode,
            body.router_host,
            body.router_user,
            body.router_pass,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


# --- Isolated Demo Preview Endpoints (safe to call even while live monitor runs) ---
@app.get("/api/demo/state")
async def get_demo_state() -> dict[str, Any]:
    state = dict(demo_preview.tick_and_get_state())
    state["demo_server"] = IS_DEMO_SERVER
    return state


@app.get("/api/demo/visits")
async def get_demo_visits(
    mac: str = "",
    minutes: int = 1440,
    limit: int = 200,
    q: str = "",
    hide_noise: int = 0,
    clean_sites: int = 0,
) -> dict[str, Any]:
    clamped_min = 0 if minutes <= 0 else max(1, min(minutes, 525600))
    clamped_lim = max(1, min(limit, 500))
    return demo_preview.get_device_visits(mac or None, clamped_min, clamped_lim, q, bool(hide_noise), bool(clean_sites))


@app.get("/api/demo/devices/{mac}/history")
async def get_demo_device_history(mac: str, minutes: int = 30) -> dict[str, Any]:
    return {"mac": mac.upper(), "samples": demo_preview.get_device_history(mac, minutes=minutes)}


@app.get("/api/demo/devices/{mac}/activity")
async def get_demo_device_activity(mac: str) -> dict[str, Any]:
    return demo_preview.get_device_activity(mac)


@app.get("/api/demo/devices/{mac}/usage")
async def get_demo_device_usage(mac: str, range: str = "today") -> dict[str, Any]:
    return demo_preview.get_device_site_usage(mac, range)


@app.get("/api/demo/local/connections")
async def get_demo_local_connections() -> dict[str, Any]:
    return {"connections": demo_preview.get_local_connections()}


@app.get("/api/demo/setup/status")
async def get_demo_setup_status() -> dict[str, Any]:
    return await asyncio.to_thread(get_setup_status, demo_preview, True)


@app.post("/api/devices/{mac}/nickname")
async def set_nickname(mac: str, body: NicknameBody) -> dict[str, Any]:
    ok = monitor.update_nickname(mac, body.nickname)
    if not ok:
        raise HTTPException(status_code=404, detail="Device MAC not found")
    return {"ok": True, "mac": mac.upper(), "nickname": body.nickname.strip() or None}


@app.post("/api/router/traffic-monitor")
async def toggle_traffic_monitor(body: ToggleBody) -> dict[str, Any]:
    if IS_DEMO_SERVER or router is None:
        return {"ok": True, "enabled": body.enabled}
    if not router.capabilities.traffic_monitor_toggle:
        return {"ok": False, "enabled": False, "error": "Not supported in Universal LAN Mode"}
    ok = await asyncio.to_thread(router.set_traffic_monitor, body.enabled)
    return {"ok": ok, "enabled": body.enabled}


@app.get("/api/router/brands")
async def get_router_brands() -> dict[str, Any]:
    return {
        "brands": ROUTER_BRANDS,
        "active_adapter": router.adapter_name if router is not None else "demo",
    }


@app.post("/api/router/connect")
async def post_router_connect(body: RouterSetupBody) -> dict[str, Any]:
    if IS_DEMO_SERVER:
        return {"ok": True, "demo": True, "message": "Demo Mode router login simulated."}
    host = (body.router_host or "").strip()
    if not host or host.lower() == "auto":
        host = settings.router_host
    brand = (body.router_mode or "auto").strip().lower()
    user = (body.router_user or ("root" if brand == "openwrt" else "admin")).strip() or "admin"
    password = body.router_pass or ""
    if not password:
        return {"ok": False, "error": "Please enter your router admin password.", "router_url": f"http://{host}"}

    client, resolved_brand, err = await asyncio.to_thread(connect_and_authenticate, brand, host, user, password)
    if client is None:
        return {
            "ok": False,
            "unsupported_brand": True,
            "router_url": f"http://{host}",
            "error": (
                f"Could not sign in automatically ({err}). "
                "Your router may use a different brand protocol or password; click 'Open Router Admin Window Directly' below to sign in directly."
            ),
        }

    global router
    router = client
    if isinstance(monitor, NetworkMonitor):
        monitor.set_router(client)
    try:
        await asyncio.to_thread(save_router_config, resolved_brand, host, user, password)
    except Exception:
        pass
    return {
        "ok": True,
        "brand": resolved_brand,
        "router_host": host,
        "message": f"Signed in via {resolved_brand}! Router controls are now unlocked.",
    }


@app.post("/api/router/open-admin")
async def post_router_open_admin() -> dict[str, Any]:
    host = router.host if router is not None else settings.router_host
    url = f"http://{host}"
    if _router_window_opener is not None:
        opened = _router_window_opener(url)
        if opened:
            return {"ok": True, "url": url, "mode": "window"}
    try:
        webbrowser.open(url)
        return {"ok": True, "url": url, "mode": "browser"}
    except Exception as exc:
        return {"ok": False, "url": url, "error": str(exc)}


@app.post("/api/devices/{mac}/dns-block")
async def post_device_dns_block(mac: str, body: DnsBlockBody) -> dict[str, Any]:
    return await asyncio.to_thread(monitor.set_dns_block, mac, body.blocked)


@app.post("/api/devices/kick-all")
async def post_devices_kick_all(body: KickBody) -> dict[str, Any]:
    return await asyncio.to_thread(monitor.kick_all_devices, body.duration_sec)


@app.post("/api/devices/{mac}/kick")
async def post_device_kick(mac: str, body: KickBody) -> dict[str, Any]:
    return await asyncio.to_thread(monitor.kick_device, mac, body.duration_sec)


@app.post("/api/devices/{mac}/ban")
async def post_device_ban(mac: str) -> dict[str, Any]:
    return await asyncio.to_thread(monitor.ban_device, mac)


@app.post("/api/devices/{mac}/unban")
async def post_device_unban(mac: str) -> dict[str, Any]:
    return await asyncio.to_thread(monitor.unban_device, mac)


@app.post("/api/devices/{mac}/bandwidth-cap")
async def post_device_bandwidth_cap(mac: str, body: BandwidthCapBody) -> dict[str, Any]:
    return await asyncio.to_thread(
        monitor.set_bandwidth_cap,
        mac,
        body.down_kbps,
        body.up_kbps,
        body.precedence,
    )


@app.delete("/api/devices/{mac}/bandwidth-cap")
async def delete_device_bandwidth_cap(mac: str) -> dict[str, Any]:
    return await asyncio.to_thread(monitor.remove_bandwidth_cap, mac)


@app.get("/api/storage/stats")
async def get_storage_stats() -> dict[str, Any]:
    return await asyncio.to_thread(monitor.get_storage_stats)


@app.post("/api/demo/devices/{mac}/dns-block")
async def post_demo_device_dns_block(mac: str, body: DnsBlockBody) -> dict[str, Any]:
    return demo_preview.set_dns_block(mac, body.blocked)


@app.post("/api/demo/devices/kick-all")
async def post_demo_devices_kick_all(body: KickBody) -> dict[str, Any]:
    return demo_preview.kick_all_devices(body.duration_sec)


@app.post("/api/demo/devices/{mac}/kick")
async def post_demo_device_kick(mac: str, body: KickBody) -> dict[str, Any]:
    return demo_preview.kick_device(mac, body.duration_sec)


@app.post("/api/demo/devices/{mac}/ban")
async def post_demo_device_ban(mac: str) -> dict[str, Any]:
    return demo_preview.ban_device(mac)


@app.post("/api/demo/devices/{mac}/unban")
async def post_demo_device_unban(mac: str) -> dict[str, Any]:
    return demo_preview.unban_device(mac)


@app.post("/api/demo/devices/{mac}/bandwidth-cap")
async def post_demo_device_bandwidth_cap(mac: str, body: BandwidthCapBody) -> dict[str, Any]:
    return demo_preview.set_bandwidth_cap(mac, body.down_kbps, body.up_kbps, body.precedence)


@app.delete("/api/demo/devices/{mac}/bandwidth-cap")
async def delete_demo_device_bandwidth_cap(mac: str) -> dict[str, Any]:
    return demo_preview.remove_bandwidth_cap(mac)


@app.get("/api/demo/storage/stats")
async def get_demo_storage_stats() -> dict[str, Any]:
    return demo_preview.get_storage_stats()


@app.get("/api/dns-shield")
async def get_dns_shield() -> dict[str, Any]:
    return await asyncio.to_thread(monitor.get_dns_shield_state)


@app.post("/api/dns-shield/adblock")
async def post_dns_shield_adblock(body: AdblockToggleBody) -> dict[str, Any]:
    return await asyncio.to_thread(monitor.set_adblock_enabled, body.enabled)


@app.post("/api/dns-shield/update-list")
async def post_dns_shield_update_list() -> dict[str, Any]:
    return await asyncio.to_thread(monitor.update_adblock_list)


@app.post("/api/dns-shield/rules")
async def post_dns_shield_rule(body: CustomDnsRuleBody) -> dict[str, Any]:
    return await asyncio.to_thread(monitor.add_custom_dns_rule, body.scope, body.domain, body.action)


@app.delete("/api/dns-shield/rules")
async def delete_dns_shield_rule(body: CustomDnsRuleBody) -> dict[str, Any]:
    return await asyncio.to_thread(monitor.remove_custom_dns_rule, body.scope, body.domain, body.action)


@app.post("/api/devices/{mac}/filter-rules")
async def post_device_filter_rules(mac: str, body: DeviceFilterRulesBody) -> dict[str, Any]:
    return await asyncio.to_thread(
        monitor.set_device_filter_rules,
        mac,
        body.blocked_apps,
        body.adblock_bypass,
        body.block_trackers,
    )


@app.get("/api/demo/dns-shield")
async def get_demo_dns_shield() -> dict[str, Any]:
    return demo_preview.get_dns_shield_state()


@app.post("/api/demo/dns-shield/adblock")
async def post_demo_dns_shield_adblock(body: AdblockToggleBody) -> dict[str, Any]:
    return demo_preview.set_adblock_enabled(body.enabled)


@app.post("/api/demo/dns-shield/update-list")
async def post_demo_dns_shield_update_list() -> dict[str, Any]:
    return demo_preview.update_adblock_list()


@app.post("/api/demo/dns-shield/rules")
async def post_demo_dns_shield_rule(body: CustomDnsRuleBody) -> dict[str, Any]:
    return demo_preview.add_custom_dns_rule(body.scope, body.domain, body.action)


@app.delete("/api/demo/dns-shield/rules")
async def delete_demo_dns_shield_rule(body: CustomDnsRuleBody) -> dict[str, Any]:
    return demo_preview.remove_custom_dns_rule(body.scope, body.domain, body.action)


@app.post("/api/demo/devices/{mac}/filter-rules")
async def post_demo_device_filter_rules(mac: str, body: DeviceFilterRulesBody) -> dict[str, Any]:
    return demo_preview.set_device_filter_rules(
        mac,
        body.blocked_apps,
        body.adblock_bypass,
        body.block_trackers,
    )


@app.get("/api/privacy/spy-o-meter")
async def get_privacy_spy_o_meter(hours: int = 24) -> dict[str, Any]:
    clamped = 0 if hours == 0 else max(1, min(hours, 8760))
    return await asyncio.to_thread(monitor.get_spy_o_meter, clamped)


@app.post("/api/privacy/devices/{mac}/block-trackers")
async def post_privacy_block_trackers(mac: str, body: ToggleBody) -> dict[str, Any]:
    return await asyncio.to_thread(monitor.set_device_block_trackers, mac, body.enabled)


@app.get("/api/demo/privacy/spy-o-meter")
async def get_demo_privacy_spy_o_meter(hours: int = 24) -> dict[str, Any]:
    clamped = 0 if hours == 0 else max(1, min(hours, 8760))
    return demo_preview.get_spy_o_meter(clamped)


@app.post("/api/demo/privacy/devices/{mac}/block-trackers")
async def post_demo_privacy_block_trackers(mac: str, body: ToggleBody) -> dict[str, Any]:
    return demo_preview.set_device_block_trackers(mac, body.enabled)


@app.get("/api/dns-shield/blocked-ads")
async def get_blocked_ads(
    mac: str = "",
    q: str = "",
    limit: int = 100,
    offset: int = 0,
) -> dict[str, Any]:
    return await asyncio.to_thread(
        monitor.get_blocked_ads,
        mac or None,
        q,
        max(1, min(limit, 500)),
        max(0, offset),
    )


@app.get("/api/dns-shield/blocked-ads/export")
async def export_blocked_ads(mac: str = "", q: str = "") -> Response:
    csv_data = await asyncio.to_thread(monitor.export_blocked_ads_csv, mac or None, q)
    return Response(
        content=csv_data,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="wifi-pulse-blocked-ads.csv"'},
    )


@app.get("/api/demo/dns-shield/blocked-ads")
async def get_demo_blocked_ads(
    mac: str = "",
    q: str = "",
    limit: int = 100,
    offset: int = 0,
) -> dict[str, Any]:
    return demo_preview.get_blocked_ads(
        mac=mac or None,
        search=q,
        limit=max(1, min(limit, 500)),
        offset=max(0, offset),
    )


@app.get("/api/demo/dns-shield/blocked-ads/export")
async def export_demo_blocked_ads(mac: str = "", q: str = "") -> Response:
    csv_data = demo_preview.export_blocked_ads_csv(mac=mac or None, search=q)
    return Response(
        content=csv_data,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="wifi-pulse-blocked-ads-demo.csv"'},
    )


@app.post("/api/router/bounce-wifi")
async def post_router_bounce_wifi() -> dict[str, Any]:
    return await asyncio.to_thread(monitor.refresh_all_devices_dns)


@app.post("/api/demo/router/bounce-wifi")
async def post_demo_router_bounce_wifi() -> dict[str, Any]:
    return demo_preview.refresh_all_devices_dns()


@app.post("/api/router/lan-dns")
async def toggle_router_lan_dns(body: LanDnsBody) -> dict[str, Any]:
    if not IS_DEMO_SERVER and router is not None and not router.capabilities.dhcp_dns_control:
        return {"ok": False, "error": "Router DHCP DNS control is not available in Universal LAN Mode"}
    target: str | bool = body.mode if body.mode is not None else bool(body.enabled)
    return await asyncio.to_thread(monitor.set_router_lan_dns, target)


@app.post("/api/dns/fix-all")
async def post_dns_fix_all(body: FixDnsBody | None = None) -> dict[str, Any]:
    refresh = bool(body.refresh_devices) if body else False
    return await asyncio.to_thread(monitor.fix_all_dns, refresh)


@app.post("/api/demo/dns/fix-all")
async def post_demo_dns_fix_all(body: FixDnsBody | None = None) -> dict[str, Any]:
    refresh = bool(body.refresh_devices) if body else False
    return demo_preview.fix_all_dns(refresh)


@app.post("/api/polling")
async def toggle_polling(body: ToggleBody) -> dict[str, Any]:
    monitor.set_paused(not body.enabled)
    return {"ok": True, "paused": monitor.paused}


@app.post("/api/stats/reset-sessions")
async def reset_sessions() -> dict[str, Any]:
    monitor.reset_sessions()
    return {"ok": True}


@app.get("/api/lan-auth/status")
async def get_lan_auth_status(request: Request) -> dict[str, Any]:
    client_host = request.client.host if request.client else "127.0.0.1"
    is_local = _is_loopback_host(client_host)
    cfg = await asyncio.to_thread(monitor.get_lan_access_config)
    authed = is_local or _verify_lan_cookie(request.cookies.get(_PIN_COOKIE_NAME))
    return {
        "is_local": is_local,
        "lan_enabled": bool(cfg.get("enabled")),
        "authenticated": authed,
    }


@app.post("/api/lan-auth/login")
async def post_lan_auth_login(body: LanPinBody) -> Response:
    ok = await asyncio.to_thread(monitor.verify_lan_pin, body.pin)
    if not ok:
        raise HTTPException(status_code=401, detail="Incorrect PIN")
    resp = JSONResponse({"ok": True})
    resp.set_cookie(
        _PIN_COOKIE_NAME,
        _sign_lan_cookie(),
        httponly=True,
        samesite="lax",
        max_age=7 * 86400,
    )
    return resp


@app.post("/api/lan-auth/logout")
async def post_lan_auth_logout() -> Response:
    resp = JSONResponse({"ok": True})
    resp.delete_cookie(_PIN_COOKIE_NAME)
    return resp


@app.get("/api/lan-access")
async def get_lan_access() -> dict[str, Any]:
    return await asyncio.to_thread(monitor.get_lan_access_config)


@app.post("/api/lan-access")
async def post_lan_access(request: Request, body: LanAccessBody) -> dict[str, Any]:
    client_host = request.client.host if request.client else "127.0.0.1"
    if not _is_loopback_host(client_host):
        raise HTTPException(status_code=403, detail="LAN Phone Access settings can only be changed from This PC")
    return await asyncio.to_thread(monitor.set_lan_access_config, enabled=body.enabled, pin=body.pin)


@app.get("/api/guest-wifi")
async def get_guest_wifi() -> dict[str, Any]:
    return await asyncio.to_thread(monitor.get_guest_wifi_state, True)


@app.post("/api/guest-wifi")
async def post_guest_wifi(body: GuestWifiBody) -> dict[str, Any]:
    return await asyncio.to_thread(
        monitor.set_guest_wifi,
        enabled=body.enabled,
        ssid=body.ssid,
        password=body.password,
        down_kbps=body.down_kbps,
        up_kbps=body.up_kbps,
        isolate_clients=body.isolate_clients,
        allow_lan=body.allow_lan,
        duration_min=body.duration_min,
    )


@app.get("/api/demo/guest-wifi")
async def get_demo_guest_wifi() -> dict[str, Any]:
    return demo_preview.get_guest_wifi_state(True)


@app.post("/api/demo/guest-wifi")
async def post_demo_guest_wifi(body: GuestWifiBody) -> dict[str, Any]:
    return demo_preview.set_guest_wifi(
        enabled=body.enabled,
        ssid=body.ssid,
        password=body.password,
        down_kbps=body.down_kbps,
        up_kbps=body.up_kbps,
        isolate_clients=body.isolate_clients,
        allow_lan=body.allow_lan,
        duration_min=body.duration_min,
    )


@app.get("/api/local-domains")
async def get_local_domains() -> dict[str, Any]:
    records = await asyncio.to_thread(monitor.get_local_dns_records)
    return {"records": records}


@app.post("/api/local-domains")
async def post_local_domain(body: LocalDomainBody) -> dict[str, Any]:
    return await asyncio.to_thread(monitor.add_local_dns_record, body.hostname, body.ip, body.label)


@app.delete("/api/local-domains")
async def delete_local_domain(body: LocalDomainBody) -> dict[str, Any]:
    return await asyncio.to_thread(monitor.delete_local_dns_record, body.hostname)


@app.get("/api/demo/local-domains")
async def get_demo_local_domains() -> dict[str, Any]:
    return {"records": demo_preview.get_local_dns_records()}


@app.post("/api/demo/local-domains")
async def post_demo_local_domain(body: LocalDomainBody) -> dict[str, Any]:
    return demo_preview.add_local_dns_record(body.hostname, body.ip, body.label)


@app.delete("/api/demo/local-domains")
async def delete_demo_local_domain(body: LocalDomainBody) -> dict[str, Any]:
    return demo_preview.delete_local_dns_record(body.hostname)


@app.websocket("/ws")
async def websocket_endpoint(ws: WebSocket) -> None:
    client_host = ws.client.host if ws.client else "127.0.0.1"
    if not _is_loopback_host(client_host):
        cfg = monitor.get_lan_access_config()
        if not cfg.get("enabled") or not _verify_lan_cookie(ws.cookies.get(_PIN_COOKIE_NAME)):
            await ws.close(code=4401)
            return
    await ws.accept()
    q = monitor.subscribe()
    try:
        init_state = dict(monitor.get_state())
        init_state["demo_server"] = IS_DEMO_SERVER
        await ws.send_json(init_state)
        while True:
            state = dict(await q.get())
            state["demo_server"] = IS_DEMO_SERVER
            await ws.send_json(state)
    except WebSocketDisconnect:
        pass
    finally:
        monitor.unsubscribe(q)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="WiFi Pulse Local Router Monitor")
    parser.add_argument("--demo", action="store_true", help="Run with simulated demo telemetry")
    parser.add_argument("--mode", choices=("auto", "tplink", "generic"), default=settings.router_mode, help="Router adapter mode")
    parser.add_argument("--port", type=int, default=settings.port, help="HTTP server port")
    args = parser.parse_args()
    uvicorn.run(app, host="0.0.0.0", port=args.port, log_level="warning")
