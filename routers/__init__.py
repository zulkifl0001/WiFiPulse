"""Router adapter registry and exports."""

from routers.asuswrt import AsusWrtAdapter
from routers.base import RouterAdapter, RouterCapabilities, empty_poll_snapshot, normalize_mac
from routers.fritzbox import FritzBoxAdapter
from routers.generic_lan import GenericLanAdapter
from routers.mikrotik import MikroTikAdapter
from routers.netgear import NetgearAdapter
from routers.openwrt import OpenWrtAdapter
from routers.registry import ROUTER_BRANDS, VALID_ROUTER_MODES, connect_and_authenticate, create_router_adapter, detect_router_brand
from routers.tplink_vr300 import ArcherVR300Client, RouterError, parse_cgi_response
from routers.unifi import UniFiAdapter

__all__ = [
    "ArcherVR300Client",
    "AsusWrtAdapter",
    "FritzBoxAdapter",
    "GenericLanAdapter",
    "MikroTikAdapter",
    "NetgearAdapter",
    "OpenWrtAdapter",
    "ROUTER_BRANDS",
    "RouterAdapter",
    "RouterCapabilities",
    "RouterError",
    "UniFiAdapter",
    "VALID_ROUTER_MODES",
    "connect_and_authenticate",
    "create_router_adapter",
    "detect_router_brand",
    "empty_poll_snapshot",
    "normalize_mac",
    "parse_cgi_response",
]
