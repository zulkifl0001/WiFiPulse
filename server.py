"""FastAPI + WebSocket server for WiFi Pulse."""

from __future__ import annotations

import argparse
import asyncio
import sys
import webbrowser
from contextlib import asynccontextmanager
from typing import Any, Callable

import uvicorn
from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse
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


class NicknameBody(BaseModel):
    nickname: str = ""


class ToggleBody(BaseModel):
    enabled: bool


class LanDnsBody(BaseModel):
    mode: str | None = None
    enabled: bool | None = None


class RouterSetupBody(BaseModel):
    router_mode: str = "auto"
    router_host: str = "auto"
    router_user: str = "admin"
    router_pass: str = ""


class DnsBlockBody(BaseModel):
    blocked: bool = True


class KickBody(BaseModel):
    duration_sec: int = 15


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
) -> dict[str, Any]:
    clamped_min = max(1, min(minutes, 1440))
    clamped_lim = max(1, min(limit, 500))
    return await asyncio.to_thread(
        monitor.get_device_visits,
        mac or None,
        clamped_min,
        clamped_lim,
        q,
        bool(hide_noise),
        bool(clean_sites),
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
    clamped_min = max(1, min(minutes, 1440))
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


@app.post("/api/router/lan-dns")
async def toggle_router_lan_dns(body: LanDnsBody) -> dict[str, Any]:
    if not IS_DEMO_SERVER and router is not None and not router.capabilities.dhcp_dns_control:
        return {"ok": False, "error": "Router DHCP DNS control is not available in Universal LAN Mode"}
    target: str | bool = body.mode if body.mode is not None else bool(body.enabled)
    return await asyncio.to_thread(monitor.set_router_lan_dns, target)


@app.post("/api/polling")
async def toggle_polling(body: ToggleBody) -> dict[str, Any]:
    monitor.set_paused(not body.enabled)
    return {"ok": True, "paused": monitor.paused}


@app.post("/api/stats/reset-sessions")
async def reset_sessions() -> dict[str, Any]:
    monitor.reset_sessions()
    return {"ok": True}


@app.websocket("/ws")
async def websocket_endpoint(ws: WebSocket) -> None:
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
    uvicorn.run(app, host="127.0.0.1", port=args.port, log_level="warning")
