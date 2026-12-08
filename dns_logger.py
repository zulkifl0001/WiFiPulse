"""Built-in async UDP+TCP DNS forwarder & domain logger for all LAN devices."""

from __future__ import annotations

import asyncio
import socket
import struct
import sys
import time
from collections import OrderedDict
from typing import Any, Callable

_OPT_OUT_CANARIES = frozenset({
    "_dns.resolver.arpa",
    "use-application-dns.net",
    "mask.icloud.com",
    "mask-h2.icloud.com",
})

_SERVICE_RULES: list[tuple[tuple[str, ...], str]] = [
    (("youtube.com", "googlevideo.com", "ytimg.com", "youtu.be", "youtubei.googleapis.com", "yt3.ggpht.com", "yt4.ggpht.com"), "YouTube"),
    (("instagram.com", "cdninstagram.com", "ig.me", "igcdn.com", "igsonar.com"), "Instagram"),
    (("whatsapp.com", "whatsapp.net"), "WhatsApp"),
    (("facebook.com", "fbcdn.net", "fbsbx.com", "meta.com"), "Meta / Facebook"),
    (("tiktok.com", "tiktokv.com", "tiktokcdn.com", "musical.ly", "byteoversea.com"), "TikTok"),
    (("netflix.com", "nflxvideo.net", "nflximg.net", "nflximg.com", "nflxso.net", "netflix.net", "nflxext.com"), "Netflix"),
    (("disneyplus.com", "bamgrid.com", "dssott.com", "hulu.com"), "Disney+ / Hulu"),
    (("amazonvideo.com", "primevideo.com", "aiv-cdn.net"), "Prime Video"),
    (("vidaahub.com",), "Smart TV (VIDAA)"),
    (("spotify.com", "scdn.co", "spotifycdn.com"), "Spotify"),
    (("discord.com", "discordapp.com", "discord.gg", "discordapp.net", "discord.media"), "Discord"),
    (("playdeadlock.com", "deadlock.valve.net", "deadlock-api.com", "tracklock.gg", "statlocker.gg", "deadlocktracker.gg", "deadlock.gg"), "Deadlock"),
    (("steampowered.com", "steamcommunity.com", "steamcontent.com", "steamstatic.com", "valvesoftware.com", "steamserver.net", "valve.net", "steamconnecttest.com"), "Steam"),
    (("gamepass.com", "xboxlive.com", "xbox.com"), "Xbox / Game Pass"),
    (("playstation.com", "playstation.net", "sonyentertainmentnetwork.com"), "PlayStation"),
    # Specific multiplayer games (placed before generic publisher/platform rules)
    (("playvalorant.com", "valorant.com", "riot-geo.pas.si.riotgames.com"), "Valorant"),
    (("leagueoflegends.com", "lolesports.com"), "League of Legends"),
    (("riotgames.com", "riotcdn.net", "pvp.net"), "Riot Games"),
    (("fortnite.com", "fn.gg"), "Fortnite"),
    (("rocketleague.com", "psyonix.com"), "Rocket League"),
    (("epicgames.com", "unrealengine.com"), "Epic Games"),
    (("roblox.com", "rbxcdn.com", "robloxlabs.com"), "Roblox"),
    (("minecraft.net", "mojang.com", "minecraftservices.com", "xboxlive.minecraft.net"), "Minecraft"),
    (("r5prod-st.respawn.com", "apexlegends.com", "respawn.com"), "Apex Legends"),
    (("easports.com", "fut.ea.com", "utas.fut.ea.com", "easportsfc.com"), "EA Sports FC"),
    (("ea.com", "origin.com"), "EA"),
    (("callofduty.com", "demonware.net", "activision.com", "blizzard.com", "battle.net", "bnet-cms-us.akamaized.net"), "Call of Duty / Battle.net"),
    (("pubg.com", "pubgmobile.com", "igamecj.com", "krafton.com", "proximabeta.com"), "PUBG"),
    (("hoyoverse.com", "mihoyo.com", "yuanshen.com", "genshinimpact.com", "honkaistarrail.com"), "Genshin / Hoyoverse"),
    (("brawlstars.com", "brawlstarsgame.com"), "Brawl Stars"),
    (("clashroyale.com", "clashroyaleapp.com"), "Clash Royale"),
    (("clashofclans.com",), "Clash of Clans"),
    (("supercell.com", "supercellid.com"), "Supercell"),
    (("dota2.com",), "Dota 2"),
    (("counter-strike.net",), "CS2"),
    (("rockstargames.com", "rsg.sc", "socialclub.rockstargames.com"), "Rockstar / GTA"),
    (("ubisoft.com", "ubi.com", "ubisoftconnect.com"), "Ubisoft"),
    (("chess.com", "lichess.org"), "Chess"),
    (("twitch.tv", "ttvnw.net", "jtvnw.net"), "Twitch"),
    (("snapchat.com", "sc-cdn.net"), "Snapchat"),
    (("telegram.org", "t.me"), "Telegram"),
    (("imoim.net", "imo.im", "imolive2.com"), "imo"),
    (("linkedin.com", "licdn.com"), "LinkedIn"),
    (("autodesk.com", "autodesk360.com"), "Autodesk / Fusion 360"),
    (("yemeksepeti.com", "fd-api.com", "dhmedia.io", "deliveryhero.net", "deliveryhero.io", "usehurrier.com"), "Yemeksepeti / Delivery Hero"),
    (("trendyol.com", "tgoapps.com", "tgoapis.com", "dsmcdn.com"), "Trendyol"),
    (("getir.com", "getirapi.com"), "Getir"),
    (("migros.com.tr", "migrosone.com"), "Migros"),
    (("hepsiburada.com", "hepsifinansman.com"), "Hepsiburada"),
    (("careem.com", "careemapis.com", "careem-engineering.com"), "Careem"),
    (("isbank.com.tr",), "İş Bankası"),
    (("ziraatbank.com.tr",), "Ziraat Bankası"),
    (("bumble.com", "bumbcdn.com"), "Bumble"),
    (("tinder.com", "gotinder.com"), "Tinder"),
    (("tailscale.com", "tailscale.io"), "Tailscale VPN"),
    (("proton.me", "proton.ch", "protonvpn.com"), "Proton"),
    (("jellyfin.org",), "Jellyfin"),
    (("duolingo.com",), "Duolingo"),
    (("mangadex.org",), "MangaDex"),
    (("ftscrt.com",), "FatSecret"),
    (("uber.com",), "Uber"),
    (("fiverr.com",), "Fiverr"),
    (("shazam.com",), "Shazam"),
    (("fandom.com",), "Fandom"),
    (("p4p.arenabg.com", "exodus.desync.com", "open.free-tracker.ga", "tracker.0x7c0.com", "tracker.tamersunion.org", "opentracker.io"), "BitTorrent / P2P"),
    (("pinterest.com", "pinimg.com"), "Pinterest"),
    (("amazon.com", "media-amazon.com"), "Amazon"),
    (("apple.com", "icloud.com", "icloud-content.com", "mzstatic.com", "aaplimg.com", "cdn-apple.com"), "Apple / iCloud"),
    (("samsung.com", "samsungcloud.com", "samsungapps.com", "samsungelectronics.com", "ospserver.net", "samsungosp.com", "sbixby.com", "bixbyllm.com", "hiyaapi.com", "game-mode.net"), "Samsung"),
    (("google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "1e100.net", "gvt1.com", "gvt2.com", "ggpht.com", "googlezip.net", "withgoogle.com", "adtrafficquality.google"), "Google"),
    (("microsoft.com", "windows.com", "windowsupdate.com", "live.com", "office.com", "office.net", "office365.com", "cloud.microsoft", "sfx.ms", "azureedge.net", "msedge.net", "footprintdns.com", "azure.net", "exp-tas.com", "xboxservices.com", "msftconnecttest.com", "msecnd.net", "azure.com", "msn.com"), "Microsoft"),
    (("github.com", "githubusercontent.com", "githubassets.com"), "GitHub"),
    (("openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com", "anthropic.com", "claude.ai", "gemini.google.com", "perplexity.ai"), "AI / LLMs"),
    (("zoom.us", "zoom.com"), "Zoom"),
    (("slack.com", "slack-edge.com"), "Slack"),
    (("cloudflare.com", "cloudflare-dns.com", "cloudflareinsights.com"), "Cloudflare"),
    (("amazonaws.com", "cloudfront.net", "awsstatic.com", "awsglobalaccelerator.com"), "AWS"),
    (("akamai.net", "akamaized.net", "akamaitechnologies.com", "fastly.net", "edgecastcdn.net", "b-cdn.net", "bunnyinfra.net", "jsdelivr.net"), "CDN"),
    (("reddit.com", "redd.it", "redditmedia.com", "redditstatic.com"), "Reddit"),
    (("x.com", "twitter.com", "twimg.com"), "X / Twitter"),
]


GAME_SERVICES: frozenset[str] = frozenset({
    "Valorant",
    "League of Legends",
    "Riot Games",
    "Fortnite",
    "Rocket League",
    "Epic Games",
    "Roblox",
    "Minecraft",
    "Apex Legends",
    "EA Sports FC",
    "EA",
    "Call of Duty / Battle.net",
    "PUBG",
    "Genshin / Hoyoverse",
    "Brawl Stars",
    "Clash Royale",
    "Clash of Clans",
    "Supercell",
    "Dota 2",
    "CS2",
    "Deadlock",
    "Rockstar / GTA",
    "Ubisoft",
    "Chess",
    "Steam",
    "Xbox / Game Pass",
    "PlayStation",
})


def classify_domain(domain: str) -> str:
    """Map a domain or PTR hostname to a friendly service name or root domain."""
    d = domain.lower().strip(".")
    if not d:
        return "Unknown"
    if "glz-" in d and "pvp.net" in d:
        return "Valorant"
    if "fortnite" in d and "epicgames.com" in d:
        return "Fortnite"
    if "deadlock" in d and ("valve" in d or "steam" in d):
        return "Deadlock"
    if "instagram" in d and (d.endswith(".fbcdn.net") or d.endswith(".facebook.com")):
        return "Instagram"
    if "whatsapp" in d and (d.endswith(".fbcdn.net") or d.endswith(".facebook.com")):
        return "WhatsApp"
    if d.startswith(("google.com.", "www.google.com.", "google.co.", "www.google.co.")):
        return "Google"
    if "jumpg" in d and d.endswith("tokyo-cdn.com"):
        return "MANGA Plus"
    if d.startswith("tracker.") or ".tracker." in d:
        return "BitTorrent / P2P"
    for suffixes, label in _SERVICE_RULES:
        for s in suffixes:
            if d == s or d.endswith("." + s):
                return label
    parts = d.split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return d


def resolve_lan_ip(router_host: str = "192.168.1.1") -> str:
    """Detect the active local LAN IPv4 address used to reach the router."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((router_host, 80))
            return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"


def _read_dns_name(packet: bytes, offset: int) -> tuple[str, int]:
    """Read an RFC-1035 domain name (supports compression pointers)."""
    labels: list[str] = []
    jumped = False
    orig_next = offset
    seen_offsets: set[int] = set()

    while offset < len(packet):
        if offset in seen_offsets:
            break
        seen_offsets.add(offset)
        length = packet[offset]
        if length == 0:
            if not jumped:
                orig_next = offset + 1
            break
        if (length & 0xC0) == 0xC0:
            if offset + 1 >= len(packet):
                break
            ptr = ((length & 0x3F) << 8) | packet[offset + 1]
            if not jumped:
                orig_next = offset + 2
            jumped = True
            offset = ptr
            continue
        offset += 1
        end = offset + length
        if end > len(packet):
            break
        labels.append(packet[offset:end].decode("ascii", errors="ignore"))
        offset = end

    return ".".join(labels), orig_next


def parse_dns_query(packet: bytes) -> tuple[str | None, int]:
    """Extract (qname, qtype) from a raw DNS query packet."""
    if len(packet) < 12:
        return None, 0
    qdcount = struct.unpack("!H", packet[4:6])[0]
    if qdcount < 1:
        return None, 0
    qname, next_off = _read_dns_name(packet, 12)
    if next_off + 4 > len(packet):
        return qname or None, 0
    qtype = struct.unpack("!H", packet[next_off : next_off + 2])[0]
    return (qname.lower().strip(".") if qname else None), qtype


def _question_end_offset(query_pkt: bytes, qdcount: int) -> int:
    """Return byte offset immediately after the DNS question section."""
    offset = 12
    for _ in range(qdcount):
        _, offset = _read_dns_name(query_pkt, offset)
        offset += 4
        if offset > len(query_pkt):
            return len(query_pkt)
    return offset


def _build_nxdomain_reply(query_pkt: bytes) -> bytes:
    """Build a minimal RFC-1035 NXDOMAIN response (used to opt out of DDR _dns.resolver.arpa)."""
    if len(query_pkt) < 12:
        return b""
    txid, flags, qdcount = struct.unpack("!HHH", query_pkt[:6])
    rd = flags & 0x0100
    resp_flags = 0x8483 | rd  # QR=1, AA=1, RA=1, RCODE=3 (NXDOMAIN)
    offset = _question_end_offset(query_pkt, qdcount)
    header = struct.pack("!HHHHHH", txid, resp_flags, qdcount, 0, 0, 0)
    return header + query_pkt[12:offset]


def _build_sinkhole_reply(query_pkt: bytes, qtype: int) -> bytes:
    """Build a Pi-hole-style Null-IP DNS sinkhole response (0.0.0.0 / :: / NODATA, TTL=5).

    Returning NOERROR prevents OS resolvers from failing over to Secondary DNS.
    """
    if len(query_pkt) < 12:
        return b""
    txid, flags, qdcount = struct.unpack("!HHH", query_pkt[:6])
    rd = flags & 0x0100
    resp_flags = 0x8480 | rd  # QR=1, AA=1, RA=1, RCODE=0 (NOERROR)
    offset = _question_end_offset(query_pkt, qdcount)
    question = query_pkt[12:offset]

    ancount = 0
    answer = b""
    if qdcount >= 1:
        if qtype == 1:  # A -> 0.0.0.0
            ancount = 1
            answer = struct.pack("!HHHIH", 0xC00C, 1, 1, 5, 4) + b"\x00\x00\x00\x00"
        elif qtype == 28:  # AAAA -> ::
            ancount = 1
            answer = struct.pack("!HHHIH", 0xC00C, 28, 1, 5, 16) + (b"\x00" * 16)

    header = struct.pack("!HHHHHH", txid, resp_flags, qdcount, ancount, 0, 0)
    return header + question + answer


def _build_a_reply(query_pkt: bytes, ipv4_str: str, qtype: int, ttl: int = 60) -> bytes:
    """Build an authoritative IPv4 A reply (or NOERROR NODATA for AAAA/HTTPS)."""
    if len(query_pkt) < 12:
        return b""
    txid, flags, qdcount = struct.unpack("!HHH", query_pkt[:6])
    rd = flags & 0x0100
    resp_flags = 0x8480 | rd  # QR=1, AA=1, RA=1, RCODE=0 (NOERROR)
    offset = _question_end_offset(query_pkt, qdcount)
    question = query_pkt[12:offset]

    ancount = 0
    answer = b""
    if qdcount >= 1 and qtype == 1:
        try:
            ip_bytes = socket.inet_aton(ipv4_str)
            ancount = 1
            answer = struct.pack("!HHHIH", 0xC00C, 1, 1, max(5, int(ttl)), 4) + ip_bytes
        except OSError:
            pass

    header = struct.pack("!HHHHHH", txid, resp_flags, qdcount, ancount, 0, 0)
    return header + question + answer


def parse_dns_answers_ipv4(packet: bytes) -> list[str]:
    """Extract returned IPv4 A-record addresses from a raw DNS response."""
    if len(packet) < 12:
        return []
    qdcount, ancount = struct.unpack("!HH", packet[4:8])
    offset = 12
    for _ in range(qdcount):
        _, offset = _read_dns_name(packet, offset)
        offset += 4
        if offset > len(packet):
            return []

    ips: list[str] = []
    for _ in range(ancount):
        if offset >= len(packet):
            break
        _, offset = _read_dns_name(packet, offset)
        if offset + 10 > len(packet):
            break
        rtype, _rclass, _ttl, rdlength = struct.unpack("!HHIH", packet[offset : offset + 10])
        offset += 10
        if offset + rdlength > len(packet):
            break
        if rtype == 1 and rdlength == 4:
            ips.append(socket.inet_ntoa(packet[offset : offset + 4]))
        offset += rdlength
    return ips


class _UpstreamClientProtocol(asyncio.DatagramProtocol):
    def __init__(self, future: asyncio.Future[bytes]) -> None:
        self.future = future

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        if not self.future.done():
            self.future.set_result(data)

    def error_received(self, exc: Exception) -> None:
        if not self.future.done():
            self.future.set_exception(exc)


class _DNSServerProtocol(asyncio.DatagramProtocol):
    def __init__(self, owner: "LocalDNSServer") -> None:
        self.owner = owner
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        asyncio.create_task(self.owner._handle_query(data, addr, self.transport))


class LocalDNSServer:
    """Async UDP+TCP DNS forwarder that logs client domain queries and caches IP -> domain."""

    def __init__(
        self,
        bind_ip: str,
        port: int = 53,
        upstreams: tuple[str, ...] = ("8.8.8.8", "1.1.1.1"),
        on_query: Callable[[float, str, str, int, str, str], None] | None = None,
        filter_check: Callable[[str, str], str | None] | None = None,
    ) -> None:
        self.bind_ip = bind_ip
        self.port = port
        self.upstreams = upstreams or ("8.8.8.8", "1.1.1.1")
        self.on_query = on_query
        self.filter_check = filter_check

        self._transport: asyncio.DatagramTransport | None = None
        self._tcp_server: asyncio.AbstractServer | None = None
        self._running = False
        self._tcp_running = False
        self._error: str | None = None
        self._tcp_error: str | None = None
        self.total_queries = 0
        self.canary_blocks = 0
        self.blocked_queries = 0
        self.ad_blocked_queries = 0
        self.lan_clients: set[str] = set()
        self._blocked_ips: set[str] = set()
        self._local_records: dict[str, str] = {}
        self._ip_to_domain: OrderedDict[str, tuple[str, float]] = OrderedDict()

    def set_blocked_ips(self, ips: set[str]) -> None:
        self._blocked_ips = {ip.strip() for ip in ips if ip and ip.strip()}

    def set_local_records(self, records: dict[str, str]) -> None:
        self._local_records = {
            k.lower().strip("."): v.strip()
            for k, v in (records or {}).items()
            if k and k.strip(".") and v and v.strip()
        }

    def lookup_ip(self, ip: str) -> str | None:
        entry = self._ip_to_domain.get(ip)
        return entry[0] if entry else None

    def status(self) -> dict[str, Any]:
        return {
            "running": self._running,
            "tcp_running": self._tcp_running,
            "bind_ip": self.bind_ip,
            "port": self.port,
            "total_queries": self.total_queries,
            "canary_blocks": self.canary_blocks,
            "blocked_queries": self.blocked_queries,
            "ad_blocked_queries": self.ad_blocked_queries,
            "blocked_ip_count": len(self._blocked_ips),
            "lan_client_count": len(self.lan_clients),
            "lan_clients": sorted(self.lan_clients),
            "cached_ips": len(self._ip_to_domain),
            "error": self._error,
            "tcp_error": self._tcp_error,
        }

    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        try:
            transport, _ = await loop.create_datagram_endpoint(
                lambda: _DNSServerProtocol(self),
                local_addr=(self.bind_ip, self.port),
            )
            if sys.platform == "win32":
                try:
                    sock = transport.get_extra_info("socket")
                    if sock is not None:
                        sock.ioctl(0x9800000C, False)  # SIO_UDP_CONNRESET
                except Exception:
                    pass
            self._transport = transport  # type: ignore[assignment]
            self._running = True
            self._error = None
        except OSError as exc:
            self._running = False
            self._error = str(exc)

        try:
            self._tcp_server = await asyncio.start_server(
                self._handle_tcp_client,
                self.bind_ip,
                self.port,
            )
            self._tcp_running = True
            self._tcp_error = None
        except OSError as exc:
            self._tcp_running = False
            self._tcp_error = str(exc)

    async def stop(self) -> None:
        if self._transport is not None:
            self._transport.close()
            self._transport = None
            await asyncio.sleep(0.05)
        if self._tcp_server is not None:
            self._tcp_server.close()
            try:
                await self._tcp_server.wait_closed()
            except Exception:
                pass
            self._tcp_server = None
        self._running = False
        self._tcp_running = False

    async def restart(self, new_bind_ip: str | None = None) -> None:
        """Stop and rebind the UDP+TCP DNS listeners (recovers from Windows sleep/Wi-Fi bounce)."""
        await self.stop()
        if new_bind_ip and new_bind_ip.strip() and new_bind_ip.strip() != "127.0.0.1":
            self.bind_ip = new_bind_ip.strip()
        await self.start()

    async def probe_self(self, timeout: float = 1.2) -> bool:
        """Send a lightweight UDP DNS query to ourselves to detect zombie sockets."""
        if not self._running or self._transport is None:
            return False

        # Transaction ID 0x1337, standard query, 1 question: wifipulse-healthcheck.local (A, IN)
        qname_wire = b"\x15wifipulse-healthcheck\x05local\x00"
        pkt = b"\x13\x37\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + qname_wire + b"\x00\x01\x00\x01"
        target = (self.bind_ip, self.port)

        def _send_and_wait() -> bool:
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.settimeout(timeout)
                    s.sendto(pkt, target)
                    resp, _ = s.recvfrom(512)
                    return len(resp) >= 12 and resp[:2] == b"\x13\x37"
            except OSError:
                return False

        return await asyncio.to_thread(_send_and_wait)

    async def _forward_udp(self, packet: bytes, upstream: str) -> bytes | None:
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[bytes] = loop.create_future()
        transport, _ = await loop.create_datagram_endpoint(
            lambda: _UpstreamClientProtocol(fut),
            remote_addr=(upstream, 53),
        )
        try:
            transport.sendto(packet)
            return await asyncio.wait_for(fut, timeout=2.0)
        except Exception:
            return None
        finally:
            transport.close()

    async def _forward_tcp(self, packet: bytes, upstream: str) -> bytes | None:
        writer: asyncio.StreamWriter | None = None
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(upstream, 53),
                timeout=2.5,
            )
            writer.write(struct.pack("!H", len(packet)) + packet)
            await asyncio.wait_for(writer.drain(), timeout=2.5)
            len_buf = await asyncio.wait_for(reader.readexactly(2), timeout=2.5)
            resp_len = struct.unpack("!H", len_buf)[0]
            if resp_len <= 0 or resp_len > 65535:
                return None
            return await asyncio.wait_for(reader.readexactly(resp_len), timeout=2.5)
        except Exception:
            return None
        finally:
            if writer is not None:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass

    async def _resolve_packet(self, data: bytes, client_ip: str, via_tcp: bool = False) -> bytes | None:
        qname, qtype = parse_dns_query(data)

        if qname == "wifipulse-healthcheck.local":
            return _build_a_reply(data, "127.0.0.1", qtype, ttl=5) or None

        # Opt out of RFC 9462 DDR, Firefox DoH canary, and Apple iCloud Private Relay
        if qname in _OPT_OUT_CANARIES or (qname and qname.endswith("._dns.resolver.arpa")):
            self.canary_blocks += 1
            self.lan_clients.add(client_ip)
            return _build_nxdomain_reply(data) or None

        # Custom .home / .lan local domain records
        if qname and qname in self._local_records:
            self.total_queries += 1
            self.lan_clients.add(client_ip)
            return _build_a_reply(data, self._local_records[qname], qtype, ttl=60) or None

        # Per-device full DNS Block or DNS Shield (Ad / App / Custom) rule
        blocked_reason: str | None = None
        if client_ip in self._blocked_ips:
            blocked_reason = "DNS Blocked"
        elif self.filter_check is not None and qname:
            try:
                blocked_reason = self.filter_check(client_ip, qname)
            except Exception:
                blocked_reason = None

        if blocked_reason:
            now = time.time()
            self.blocked_queries += 1
            if blocked_reason == "Blocked (Ad)":
                self.ad_blocked_queries += 1
            self.lan_clients.add(client_ip)
            if self.on_query is not None and qname and not qname.endswith((".in-addr.arpa", ".ip6.arpa", ".local")):
                try:
                    self.on_query(now, client_ip, qname, qtype, classify_domain(qname), blocked_reason)
                except Exception:
                    pass
            return _build_sinkhole_reply(data, qtype) or None

        reply: bytes | None = None
        for upstream in self.upstreams:
            if via_tcp:
                reply = await self._forward_tcp(data, upstream)
            else:
                reply = await self._forward_udp(data, upstream)
            if reply is not None:
                break

        if reply is None:
            return None

        now = time.time()
        self.total_queries += 1
        self.lan_clients.add(client_ip)

        if qname and not qname.endswith((".in-addr.arpa", ".ip6.arpa", ".local")):
            for ip in parse_dns_answers_ipv4(reply):
                self._ip_to_domain[ip] = (qname, now)
                self._ip_to_domain.move_to_end(ip)
                if len(self._ip_to_domain) > 4000:
                    self._ip_to_domain.popitem(last=False)

            if self.on_query is not None:
                try:
                    self.on_query(now, client_ip, qname, qtype, classify_domain(qname), "")
                except Exception:
                    pass

        return reply

    async def _handle_query(
        self,
        data: bytes,
        client_addr: tuple[str, int],
        server_transport: asyncio.DatagramTransport | None,
    ) -> None:
        if server_transport is None:
            return
        reply = await self._resolve_packet(data, client_addr[0], via_tcp=False)
        if reply is not None:
            server_transport.sendto(reply, client_addr)

    async def _handle_tcp_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        peer = writer.get_extra_info("peername")
        client_ip = peer[0] if isinstance(peer, tuple) and peer else "0.0.0.0"
        try:
            while True:
                try:
                    len_buf = await asyncio.wait_for(reader.readexactly(2), timeout=5.0)
                except (asyncio.IncompleteReadError, asyncio.TimeoutError):
                    break
                pkt_len = struct.unpack("!H", len_buf)[0]
                if pkt_len < 12 or pkt_len > 65535:
                    break
                data = await asyncio.wait_for(reader.readexactly(pkt_len), timeout=5.0)
                reply = await self._resolve_packet(data, client_ip, via_tcp=True)
                if reply is None:
                    break
                writer.write(struct.pack("!H", len(reply)) + reply)
                await asyncio.wait_for(writer.drain(), timeout=2.5)
        except Exception:
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


if __name__ == "__main__":
    def _send_test_query(ip: str) -> bytes:
        pkt = b"\xab\xcd\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07youtube\x03com\x00\x00\x01\x00\x01"
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(4.0)
            s.sendto(pkt, (ip, 53))
            resp, _ = s.recvfrom(2048)
            return resp

    async def _self_test() -> None:
        ip = resolve_lan_ip()
        hits: list[tuple[str, str, str]] = []
        srv = LocalDNSServer(ip, 53, on_query=lambda _t, cip, d, _qt, svc: hits.append((cip, d, svc)))
        await srv.start()
        print("DNS Server status:", srv.status())
        if srv.status()["running"]:
            resp = await asyncio.to_thread(_send_test_query, ip)
            print("Answer IPs:", parse_dns_answers_ipv4(resp))
            print("Logged hits:", hits)
        await srv.stop()

    asyncio.run(_self_test())
