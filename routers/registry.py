"""Router brand registry, detection, factory, and auto-connect helpers."""

from __future__ import annotations

import requests
import urllib3

from routers.asuswrt import AsusWrtAdapter
from routers.base import RouterAdapter
from routers.fritzbox import FritzBoxAdapter
from routers.generic_lan import GenericLanAdapter
from routers.mikrotik import MikroTikAdapter
from routers.netgear import NetgearAdapter
from routers.openwrt import OpenWrtAdapter
from routers.tplink_vr300 import ArcherVR300Client
from routers.unifi import UniFiAdapter

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

ROUTER_BRANDS: list[dict[str, object]] = [
    {"id": "auto", "label": "Auto-Detect Router Brand", "default_user": "admin", "verified": True},
    {"id": "tplink", "label": "TP-Link Archer VR300 / Classic CGI", "default_user": "admin", "verified": True},
    {"id": "asuswrt", "label": "ASUS / AsusWRT & Merlin (Beta)", "default_user": "admin", "verified": False},
    {"id": "openwrt", "label": "OpenWrt / GL.iNet (Beta)", "default_user": "root", "verified": False},
    {"id": "netgear", "label": "NETGEAR Nighthawk / Orbi (Beta)", "default_user": "admin", "verified": False},
    {"id": "unifi", "label": "Ubiquiti UniFi OS / Controller (Beta)", "default_user": "admin", "verified": False},
    {"id": "fritzbox", "label": "AVM FRITZ!Box TR-064 (Beta)", "default_user": "admin", "verified": False},
    {"id": "mikrotik", "label": "MikroTik RouterOS v7 (Beta)", "default_user": "admin", "verified": False},
    {"id": "generic", "label": "Generic LAN (No Password)", "default_user": "admin", "verified": True},
]

VALID_ROUTER_MODES: frozenset[str] = frozenset(str(b["id"]) for b in ROUTER_BRANDS)

_ADAPTER_MAP: dict[str, type[RouterAdapter]] = {
    "tplink": ArcherVR300Client,
    "asuswrt": AsusWrtAdapter,
    "openwrt": OpenWrtAdapter,
    "netgear": NetgearAdapter,
    "unifi": UniFiAdapter,
    "fritzbox": FritzBoxAdapter,
    "mikrotik": MikroTikAdapter,
}


def detect_router_brand(host: str, timeout: float = 1.6) -> str | None:
    """Best-effort HTTP fingerprint of the router brand at `host`."""
    try:
        r = requests.get(f"http://{host}/", timeout=timeout, allow_redirects=True)
        body = (r.text or "").lower()
        srv = (r.headers.get("Server") or "").lower()
        if "tp-link" in body or "archer" in body or "cgi/getparm" in body:
            return "tplink"
        if "asus" in body or "asuswrt" in body or "main_login.asp" in body:
            return "asuswrt"
        if "luci" in body or "openwrt" in body or "gl.inet" in body:
            return "openwrt"
        if "netgear" in body or "routerlogin" in body:
            return "netgear"
        if "fritz!box" in body or "avm" in body:
            return "fritzbox"
        if "mikrotik" in body or "routeros" in body or "mikrotik" in srv:
            return "mikrotik"
        if "unifi" in body or "ubnt" in body:
            return "unifi"
    except Exception:
        pass

    probes = (
        ("tplink", f"http://{host}/cgi/getParm", "POST"),
        ("openwrt", f"http://{host}/ubus", "POST"),
        ("fritzbox", f"http://{host}:49000/hostsSCPD.xml", "GET"),
        ("netgear", f"http://{host}:5000/soap/server_sa/", "GET"),
        ("unifi", f"https://{host}/api/auth/login", "GET"),
    )
    for brand, url, method in probes:
        try:
            resp = requests.request(method, url, timeout=1.2, verify=False)
            if resp.status_code in (200, 400, 401, 403, 405):
                return brand
        except Exception:
            continue
    return None


def create_router_adapter(mode: str, host: str, user: str = "admin", password: str = "") -> RouterAdapter:
    """Create the appropriate RouterAdapter for configured mode/credentials."""
    m = (mode or "auto").strip().lower()
    if m == "generic" or (m == "auto" and not password):
        return GenericLanAdapter(host)
    if m == "auto":
        detected = detect_router_brand(host) or "tplink"
        m = detected
    cls = _ADAPTER_MAP.get(m)
    if cls is None:
        return GenericLanAdapter(host)
    return cls(host, user, password)


def connect_and_authenticate(
    brand: str,
    host: str,
    user: str,
    password: str,
) -> tuple[RouterAdapter | None, str, str]:
    """Instantiate and authenticate a router adapter, auto-detecting brand if requested."""
    req = (brand or "auto").strip().lower()
    if req in _ADAPTER_MAP:
        cls = _ADAPTER_MAP[req]
        client = cls(host, user, password)
        client.login()
        return client, req, ""

    order: list[str] = []
    detected = detect_router_brand(host)
    if detected and detected in _ADAPTER_MAP:
        order.append(detected)
    for b in ("tplink", "asuswrt", "openwrt", "netgear", "unifi", "fritzbox", "mikrotik"):
        if b not in order:
            order.append(b)

    last_err = "Could not match router login protocol."
    for b in order:
        cls = _ADAPTER_MAP[b]
        try:
            client = cls(host, user, password)
            client.login()
            return client, b, ""
        except Exception as exc:
            last_err = str(exc)
    return None, "", last_err
