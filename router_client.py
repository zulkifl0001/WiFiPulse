"""Backwards-compatible re-export of TP-Link Archer VR300 client."""

from routers.tplink_vr300 import ArcherVR300Client, RouterError, parse_cgi_response

__all__ = ["ArcherVR300Client", "RouterError", "parse_cgi_response"]
