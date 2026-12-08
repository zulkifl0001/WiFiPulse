"""Activity intelligence: clean website collapsing, category breakdown, and live activity inference."""

from __future__ import annotations

import ipaddress
from typing import Any

from dns_filter import is_builtin_ad_domain

_SERVICE_CANONICAL_SITE: dict[str, str] = {
    "YouTube": "youtube.com",
    "Netflix": "netflix.com",
    "Instagram": "instagram.com",
    "WhatsApp": "whatsapp.com",
    "Meta / Facebook": "facebook.com",
    "TikTok": "tiktok.com",
    "Disney+ / Hulu": "disneyplus.com",
    "Prime Video": "primevideo.com",
    "Spotify": "spotify.com",
    "Discord": "discord.com",
    "Steam": "steampowered.com",
    "Xbox / Game Pass": "xbox.com",
    "PlayStation": "playstation.com",
    "Epic Games": "epicgames.com",
    "Riot Games": "riotgames.com",
    "Valorant": "playvalorant.com",
    "League of Legends": "leagueoflegends.com",
    "Fortnite": "fortnite.com",
    "Rocket League": "rocketleague.com",
    "Roblox": "roblox.com",
    "Minecraft": "minecraft.net",
    "Apex Legends": "apexlegends.com",
    "EA Sports FC": "easports.com",
    "EA": "ea.com",
    "Call of Duty / Battle.net": "battle.net",
    "PUBG": "pubg.com",
    "Genshin / Hoyoverse": "hoyoverse.com",
    "Brawl Stars": "brawlstars.com",
    "Clash Royale": "clashroyale.com",
    "Clash of Clans": "clashofclans.com",
    "Supercell": "supercell.com",
    "Dota 2": "dota2.com",
    "CS2": "counter-strike.net",
    "Deadlock": "playdeadlock.com",
    "Rockstar / GTA": "rockstargames.com",
    "Ubisoft": "ubisoft.com",
    "Chess": "chess.com",
    "Twitch": "twitch.tv",
    "Snapchat": "snapchat.com",
    "Telegram": "telegram.org",
    "Pinterest": "pinterest.com",
    "Amazon": "amazon.com",
    "GitHub": "github.com",
    "Reddit": "reddit.com",
    "X / Twitter": "x.com",
    "Zoom": "zoom.us",
    "Slack": "slack.com",
    "Autodesk / Fusion 360": "autodesk.com",
    "LinkedIn": "linkedin.com",
    "imo": "imo.im",
    "Smart TV (VIDAA)": "vidaahub.com",
    "Yemeksepeti / Delivery Hero": "yemeksepeti.com",
    "Trendyol": "trendyol.com",
    "Getir": "getir.com",
    "Migros": "migros.com.tr",
    "Hepsiburada": "hepsiburada.com",
    "Careem": "careem.com",
    "İş Bankası": "isbank.com.tr",
    "Ziraat Bankası": "ziraatbank.com.tr",
    "Bumble": "bumble.com",
    "Tinder": "tinder.com",
    "Tailscale VPN": "tailscale.com",
    "Proton": "proton.me",
    "Jellyfin": "jellyfin.org",
    "Duolingo": "duolingo.com",
    "MangaDex": "mangadex.org",
    "MANGA Plus": "mangaplus.shueisha.co.jp",
    "FatSecret": "fatsecret.com",
    "Uber": "uber.com",
    "Fiverr": "fiverr.com",
    "Shazam": "shazam.com",
    "Fandom": "fandom.com",
    "BitTorrent / P2P": "bittorrent",
}


def canonical_site_for_service(service: str) -> str:
    """Return canonical root website for a friendly service label, or '' if unknown."""
    return _SERVICE_CANONICAL_SITE.get(service or "", "")

_STREAMING_SERVICES = frozenset({
    "YouTube",
    "YouTube Music",
    "Netflix",
    "Prime Video",
    "Disney+ / Hulu",
    "Twitch",
    "Spotify",
    "Smart TV (VIDAA)",
    "Jellyfin",
})
_VIDEO_SERVICES = frozenset({"Netflix", "YouTube", "Prime Video", "Disney+ / Hulu", "Twitch", "TikTok"})
_SOCIAL_CHAT_SERVICES = frozenset({
    "Instagram",
    "TikTok",
    "Reddit",
    "X / Twitter",
    "Meta / Facebook",
    "WhatsApp",
    "Telegram",
    "Snapchat",
    "Pinterest",
    "imo",
    "Bumble",
    "Tinder",
})
_SOCIAL_SCROLL_SERVICES = frozenset({"Instagram", "Reddit", "X / Twitter", "Meta / Facebook", "TikTok", "Pinterest"})
_CHAT_SERVICES = frozenset({"WhatsApp", "Telegram", "Snapchat", "imo"})
_GAMING_SERVICES = frozenset({
    "Steam", "Riot Games", "Epic Games", "Xbox / Game Pass", "PlayStation", "Discord",
    "Valorant", "League of Legends", "Fortnite", "Rocket League", "Roblox", "Minecraft",
    "Apex Legends", "EA Sports FC", "EA", "Call of Duty / Battle.net", "PUBG",
    "Genshin / Hoyoverse", "Brawl Stars", "Clash Royale", "Clash of Clans",
    "Supercell", "Dota 2", "CS2", "Deadlock", "Rockstar / GTA", "Ubisoft", "Chess",
})
_GAMING_STORE_SERVICES = frozenset({"Steam", "Xbox / Game Pass", "PlayStation", "Epic Games", "Riot Games", "EA", "Ubisoft"})
_WORK_AI_SERVICES = frozenset({"GitHub", "AI / LLMs", "Zoom", "Slack", "Autodesk / Fusion 360", "LinkedIn", "Tailscale VPN", "Proton"})
_SYSTEM_SERVICES = frozenset({"Cloudflare", "AWS", "CDN", "Google", "Microsoft", "Apple / iCloud", "Samsung"})

_USER_FACING_SUBDOMAINS: dict[str, tuple[str, str]] = {
    "mail.google.com": ("Google Mail", "Work & AI"),
    "docs.google.com": ("Google Docs", "Work & AI"),
    "drive.google.com": ("Google Drive", "Work & AI"),
    "maps.google.com": ("Google Maps", "Web & Apps"),
    "meet.google.com": ("Google Meet", "Work & AI"),
    "translate.google.com": ("Google Translate", "Web & Apps"),
    "calendar.google.com": ("Google Calendar", "Work & AI"),
    "gemini.google.com": ("AI / LLMs", "Work & AI"),
    "music.youtube.com": ("YouTube Music", "Streaming"),
    "teams.microsoft.com": ("Microsoft Teams", "Work & AI"),
    "outlook.live.com": ("Outlook", "Work & AI"),
    "outlook.office365.com": ("Outlook", "Work & AI"),
    "office.com": ("Microsoft 365", "Work & AI"),
    "music.apple.com": ("Apple Music", "Streaming"),
}

_NOISE_EXACT = frozenset({
    "www.google.com",
    "google.com",
    "dns.google",
    "optimizationguide-pa.googleapis.com",
    "spot-pa.googleapis.com",
    "play.googleapis.com",
    "play-fe.googleapis.com",
    "app-measurement.com",
    "b.6sc.co",
    "use-application-dns.net",
    "mask.icloud.com",
    "mask-h2.icloud.com",
    "_dns.resolver.arpa",
    "test-gateway.instagram.com",
    "gateway.instagram.com",
    "graph.instagram.com",
    "graph.facebook.com",
    "b-graph.facebook.com",
    "b-api.facebook.com",
    "api.whatsapp.net",
    "g.whatsapp.net",
    "api.x.com",
    "api.twitter.com",
    "gateway.facebook.com",
    "mqtt.c10r.facebook.com",
    "star.c10r.facebook.com",
    "z-m-gateway.facebook.com",
    "edge-chat.facebook.com",
    "chat-e2ee.facebook.com",
    "rupload.facebook.com",
    "config.edge.skype.com",
    "c.bing.com",
    "time.android.com",
    "time.windows.com",
    "time.cloudflare.com",
    "csp.withgoogle.com",
    "tunnel.googlezip.net",
    "d.joinhoney.com",
    "s.joinhoney.com",
    "cdn.honey.io",
    "easylist-downloads.adblockplus.org",
    "mcp.netlify.com",
    "catalog.gamepass.com",
    "device.auth.xboxlive.com",
    "title.mgt.xboxlive.com",
    "xsts.auth.xboxlive.com",
    "user.auth.xboxlive.com",
    "steamconnecttest.com",
    "graph-fallback.facebook.com",
    "chat-e2ee-mini.facebook.com",
    "crashlogs.whatsapp.net",
    "ichnaea.netflix.com",
    "customerevents.netflix.com",
    "nrdp.nm.push.prod.netflix.com",
    "api.weather.com",
    "cc-api-data.adobe.io",
    "asusactivateservice.azurewebsites.net",
    "imodns.azurewebsites.net",
    "conf.letsmessagenow.com",
    "pubsub.pubnub.com",
    "chat.stream-io-api.com",
})

_NOISE_SUBSTRINGS = (
    "3gppnetwork.org",
    "doubleclick.net",
    "googlesyndication.com",
    "6sc.co",
    "app-measurement.com",
    "crashlytics",
    "firebaselogging",
    "fcm.googleapis.com",
    "msftncsi",
    "msftconnecttest",
    "connectivitycheck.",
    "events.data.microsoft.com",
    "settings-win.data.microsoft.com",
    "discovery.steamserver.net",
    "push.apple.com",
    "time.apple.com",
    "logs.netflix.com",
    "netseer-ipaddr-assoc",
    "swypeconnect.com",
    "mqtt-mini.",
    "mqtt.c10r.",
    "star.c10r.",
    "edge-mqtt.",
    "dgw.c10r.",
    "star-mini.c10r.",
    "gateway.facebook.com",
    "test-gateway.",
    "push-notifications.",
    "metrics.",
    "telemetry.",
    "otel.",
    "digicert.com",
    "lencr.org",
    "pki.goog",
    "safebrowsing-chrome.",
    "fastly-edge.com",
    "dynatrace.com",
    "launchdarkly.com",
    "marketingcloudapis.com",
    "incognia.com",
    "glpals.com",
    ".gx.nvidia.com",
    ".gfe.nvidia.com",
    "ota.nvidia.com",
    "gfwsl.geforce.com",
    "disquscdn.com",
    "opentracker.io",
    "pool.ntp.org",
    "adblockplus.org",
    "xboxservices.com",
    "rog-live-service.asus.com",
    "gaming-config.asus.com",
    "api-prod.nvidia.com",
    "apps.gxn.nvidia.com",
    "ops-gx.nvidia.com",
    "ngx.download.nvidia.com",
    "login.nvidia.com",
    "nvidiagrid.net",
    "pndsn.com",
    "pubnub.com",
    "stream-io-api.com",
    "letsmessagenow.com",
    "mwmwebapis.com",
    "revenuecat.com",
    "perimeterx.net",
    "privacy-mgmt.com",
    "efilli.com",
    "mlink.com.tr",
    "sbixby.com",
    "bixbyllm.com",
    "hiyaapi.com",
    "game-mode.net",
    "footprintdns.com",
    "microsoftaik.azure.net",
    "exp-tas.com",
    "msedge.net",
    "awsglobalaccelerator.com",
    "bunnyinfra.net",
    "b-cdn.net",
    "jsdelivr.net",
)

_SECOND_LEVEL_TLDS = frozenset({"co", "com", "org", "net", "gov", "edu", "ac"})


def _extract_root_domain(domain: str) -> str:
    d = domain.lower().strip(".")
    if d.startswith("www."):
        d = d[4:]
    parts = [p for p in d.split(".") if p]
    if not parts or parts[-1].isdigit():
        return ""
    if len(parts) <= 2:
        return ".".join(parts)
    if len(parts[-1]) == 2 and parts[-2] in _SECOND_LEVEL_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _is_noise_domain(d: str) -> bool:
    if not d or d in _NOISE_EXACT:
        return True
    if d.endswith((".arpa", ".local", ".invalid", ".example", ".ntp.org", ".pool.ntp.org")):
        return True
    if is_builtin_ad_domain(d):
        return True
    if d.startswith(("stun.", "clients", "ocsp.", "crl.")) and (
        d.startswith("stun.") or ".stun." in d or d.startswith("ocsp.") or d.startswith("crl.")
        or (d.startswith("clients") and d.endswith(".google.com"))
    ):
        return True
    if ".stun." in d or ".ocsp." in d or ".crl." in d:
        return True
    return any(sub in d for sub in _NOISE_SUBSTRINGS)


def classify_category(service: str, domain: str) -> str:
    """Classify a (service, domain) pair into a high-level household activity category."""
    d = domain.lower().strip(".")
    if d in _USER_FACING_SUBDOMAINS:
        return _USER_FACING_SUBDOMAINS[d][1]
    if service in _STREAMING_SERVICES:
        return "Streaming"
    if service in _SOCIAL_CHAT_SERVICES:
        return "Social & Chat"
    if service in _GAMING_SERVICES:
        return "Gaming"
    if service in _WORK_AI_SERVICES:
        return "Work & AI"
    if service in _SYSTEM_SERVICES or _is_noise_domain(d) or d.endswith(("gstatic.com", "googleapis.com")):
        return "System"
    return "Web & Apps"


def _is_ip_literal(value: str) -> bool:
    s = value.strip().strip(".")
    if s.startswith("[") and s.endswith("]"):
        s = s[1:-1]
    if not s:
        return False
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def clean_visited_site(domain: str, service: str) -> tuple[str, str, str] | None:
    """Return (clean_site, clean_service, category) or None if background/OS/telemetry noise."""
    d = domain.lower().strip(".")
    if not d:
        return None
    if _is_ip_literal(d):
        if service in _SERVICE_CANONICAL_SITE:
            return _SERVICE_CANONICAL_SITE[service], service, classify_category(service, d)
        return None
    if d in _USER_FACING_SUBDOMAINS:
        clean_svc, cat = _USER_FACING_SUBDOMAINS[d]
        return d, clean_svc, cat
    if _is_noise_domain(d):
        return None
    if d == "music.youtube.com":
        return "music.youtube.com", "YouTube Music", "Streaming"
    if service == "AI / LLMs":
        return _extract_root_domain(d), "AI / LLMs", "Work & AI"
    if service in _SERVICE_CANONICAL_SITE:
        return _SERVICE_CANONICAL_SITE[service], service, classify_category(service, d)
    if service in _SYSTEM_SERVICES or d.endswith(("gstatic.com", "googleapis.com")):
        return None
    root = _extract_root_domain(d)
    if not root or _is_noise_domain(root):
        return None
    return root, root, classify_category(service, root)


def collapse_clean_visits(visits: list[dict[str, Any]], dedupe_window_sec: float = 90.0) -> list[dict[str, Any]]:
    """Filter out background noise and collapse repeated queries for the same site within a window."""
    out: list[dict[str, Any]] = []
    last_seen_by_key: dict[tuple[str, str], float] = {}

    for v in visits:
        orig_domain = v.get("domain", "")
        orig_service = v.get("service", "")
        blocked_reason = str(v.get("blocked_reason") or "")
        mac = v.get("mac", "")
        ts = float(v.get("ts") or 0.0)

        if blocked_reason:
            key = (mac, f"{blocked_reason}:{orig_domain}")
            prev_ts = last_seen_by_key.get(key)
            if prev_ts is not None and abs(prev_ts - ts) <= 30.0:
                continue
            last_seen_by_key[key] = ts
            item = dict(v)
            item["raw_domain"] = orig_domain
            out.append(item)
            continue

        cleaned = clean_visited_site(orig_domain, orig_service)
        if cleaned is None:
            continue
        site, clean_service, category = cleaned
        mac = v.get("mac", "")
        ts = float(v.get("ts") or 0.0)
        key = (mac, site)
        prev_ts = last_seen_by_key.get(key)
        if prev_ts is not None and abs(prev_ts - ts) <= dedupe_window_sec:
            continue
        last_seen_by_key[key] = ts
        item = dict(v)
        item["raw_domain"] = orig_domain
        item["domain"] = site
        item["service"] = clean_service
        item["category"] = category
        out.append(item)
    return out


def compute_category_breakdown(domains: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Aggregate hit counts by high-level activity category (excluding System noise)."""
    by_cat: dict[str, int] = {}
    svc_hits: dict[str, dict[str, int]] = {}
    total_hits = 0

    for row in domains:
        dom = row.get("domain", "")
        svc = row.get("service", "")
        hits = int(row.get("hit_count") or 0)
        if hits <= 0:
            continue
        cleaned = clean_visited_site(dom, svc)
        if cleaned is None:
            continue
        _site, clean_svc, cat = cleaned
        if cat == "System":
            continue
        by_cat[cat] = by_cat.get(cat, 0) + hits
        cat_svcs = svc_hits.setdefault(cat, {})
        cat_svcs[clean_svc] = cat_svcs.get(clean_svc, 0) + hits
        total_hits += hits

    if total_hits <= 0:
        return []

    result: list[dict[str, Any]] = []
    for cat, hits in sorted(by_cat.items(), key=lambda kv: -kv[1]):
        top_svcs = [
            s for s, _h in sorted(svc_hits[cat].items(), key=lambda kv: -kv[1])[:3]
        ]
        result.append({
            "category": cat,
            "hits": hits,
            "pct": round((hits / total_hits) * 100.0, 1),
            "top_services": top_svcs,
        })
    return result


def infer_device_activity(
    *,
    is_online: bool,
    avg_dl_bps: float,
    peak_dl_bps: float,
    avg_ul_bps: float,
    peak_ul_bps: float,
    avg_pps: float,
    recent_queries: list[dict[str, Any]],
    now: float,
    prev_activity: dict[str, Any] | None = None,
    has_bandwidth: bool = True,
) -> dict[str, Any]:
    """Infer a human-readable 'Now Doing' activity from recent DNS + bandwidth patterns."""

    def _finish(
        key: str,
        category: str,
        label: str,
        detail: str,
        service: str | None = None,
        quality: str | None = None,
        dns_hidden: bool = False,
    ) -> dict[str, Any]:
        if prev_activity and prev_activity.get("key") == key and prev_activity.get("active_since"):
            since = float(prev_activity["active_since"])
        else:
            since = now
        return {
            "key": key,
            "category": category,
            "label": label,
            "detail": detail,
            "service": service,
            "quality": quality,
            "dns_hidden": dns_hidden,
            "active_since": since,
            "duration_sec": max(0, int(now - since)),
        }

    if not is_online:
        return _finish("offline", "Offline", "Offline", "Device is currently disconnected")

    freshest: tuple[str, str, str, float] | None = None
    has_call_signal = False
    call_svc = "Call"
    has_any_recent_dns = len(recent_queries) > 0
    gv_nodes_60s: set[str] = set()

    for q in recent_queries:
        ts = float(q.get("ts") or 0.0)
        age = max(0.0, now - ts)
        if age > 300.0:
            continue
        dom = (q.get("domain") or "").lower().strip(".")
        svc = q.get("service") or ""
        if age <= 60.0 and (dom == "googlevideo.com" or dom.endswith(".googlevideo.com")):
            gv_nodes_60s.add(dom)
        if age <= 180.0:
            if svc in ("Zoom", "Discord", "WhatsApp") or dom in ("meet.google.com", "teams.microsoft.com"):
                has_call_signal = True
                call_svc = svc if svc in ("Zoom", "Discord", "WhatsApp") else (
                    "Google Meet" if dom == "meet.google.com" else "Teams"
                )
            elif dom.startswith("stun.") or ".stun." in dom:
                has_call_signal = True
        cleaned = clean_visited_site(dom, svc)
        if cleaned is None:
            continue
        site, clean_svc, cat = cleaned
        if cat == "System":
            continue
        if freshest is None:
            freshest = (site, clean_svc, cat, age)

    # 3. Video / Voice Call
    if has_call_signal and avg_ul_bps >= 220_000 and avg_dl_bps >= 220_000:
        return _finish(
            f"call:{call_svc}",
            "Calls",
            f"Video / Voice Call ({call_svc})",
            f"Symmetric call traffic · {avg_dl_bps / 1e6:.1f}↓ / {avg_ul_bps / 1e6:.1f}↑ Mbps",
            service=call_svc,
        )

    # 4. Video Streaming & Short-form Reels/Shorts
    if freshest and freshest[1] == "Instagram" and (avg_dl_bps >= 700_000 or peak_dl_bps >= 2_000_000):
        return _finish(
            "stream:Instagram:Reels",
            "Streaming",
            "Instagram Reels / Video",
            f"Video burst · ~{avg_dl_bps / 1e6:.1f} Mbps",
            service="Instagram",
        )

    if freshest and freshest[1] in _VIDEO_SERVICES and (avg_dl_bps >= 600_000 or peak_dl_bps >= 2_000_000):
        _site, svc, _cat, _age = freshest
        eff = max(avg_dl_bps, peak_dl_bps * 0.55)
        if eff >= 15_000_000:
            quality = "4K"
        elif eff >= 4_500_000:
            quality = "1080p+"
        elif eff >= 1_800_000:
            quality = "720p"
        elif eff >= 600_000:
            quality = "480p"
        else:
            quality = "144p-360p"

        if svc == "YouTube" and len(gv_nodes_60s) >= 3:
            return _finish(
                "stream:YouTube:Shorts",
                "Streaming",
                "YouTube Shorts / Multi-stream",
                f"{len(gv_nodes_60s)} video CDN nodes in 60s · ~{avg_dl_bps / 1e6:.1f} Mbps",
                service="YouTube",
                quality="Shorts / Multi",
            )
        if svc == "TikTok":
            label = "Watching TikTok"
            key = "stream:TikTok"
        elif svc in ("Netflix", "Prime Video", "Disney+ / Hulu"):
            label = f"Streaming {svc} ({quality})"
            key = f"stream:{svc}:{quality}"
        else:
            label = f"Watching {svc} ({quality})"
            key = f"stream:{svc}:{quality}"
        return _finish(
            key,
            "Streaming",
            label,
            f"Active video bitrate ~{avg_dl_bps / 1e6:.1f} Mbps",
            service=svc,
            quality=quality,
        )

    # 5. Heavy Downloads
    if avg_dl_bps >= 12_000_000:
        if freshest and freshest[1] in _GAMING_STORE_SERVICES:
            svc = freshest[1]
            return _finish(
                f"dl:{svc}",
                "Downloads",
                f"Downloading on {svc}",
                f"Sustained {avg_dl_bps / 1e6:.1f} Mbps download",
                service=svc,
            )
        if freshest:
            svc = freshest[1]
            return _finish(
                f"dl:{svc}",
                "Downloads",
                f"Downloading ({svc})",
                f"Sustained {avg_dl_bps / 1e6:.1f} Mbps download",
                service=svc,
            )
        return _finish(
            "dl:hidden",
            "Downloads",
            "Heavy Download / Sync (DNS hidden)",
            f"Sustained {avg_dl_bps / 1e6:.1f} Mbps with encrypted/cached DNS",
            dns_hidden=True,
        )

    # 6. Uploads / Cloud Backup
    if avg_ul_bps >= 2_500_000 and avg_ul_bps >= avg_dl_bps * 0.45:
        if freshest:
            svc = freshest[1]
            return _finish(
                f"ul:{svc}",
                "Downloads",
                f"Uploading ({svc})",
                f"Sustained {avg_ul_bps / 1e6:.1f} Mbps upload",
                service=svc,
            )
        return _finish(
            "ul:hidden",
            "Downloads",
            "Background Upload / Cloud Sync (DNS hidden)",
            f"Sustained {avg_ul_bps / 1e6:.1f} Mbps upload with encrypted/cached DNS",
            dns_hidden=True,
        )

    # 7. Gaming
    if freshest and freshest[1] in _GAMING_SERVICES and has_bandwidth and (
        avg_pps >= 20 or avg_dl_bps >= 120_000 or peak_dl_bps >= 350_000
    ):
        svc = freshest[1]
        label = "On Discord" if svc == "Discord" else f"Playing {svc}"
        return _finish(
            f"game:{svc}",
            "Gaming",
            label,
            f"{avg_pps:.0f} pkt/s · {svc}",
            service=svc,
        )

    # 8. Audio Streaming
    if freshest and freshest[1] in ("Spotify", "YouTube Music") and has_bandwidth and (
        avg_dl_bps >= 45_000 or peak_dl_bps >= 180_000
    ):
        svc = freshest[1]
        return _finish(
            f"audio:{svc}",
            "Streaming",
            f"Listening to {svc}",
            f"Audio stream · {avg_dl_bps / 1e3:.0f} Kbps",
            service=svc,
        )

    # 9. Active Social / AI / Web Browsing
    if freshest and freshest[3] <= 180:
        site, svc, cat, age = freshest
        if not has_bandwidth:
            if age <= 90:
                return _finish(
                    f"dns:{site}",
                    cat,
                    f"Recent DNS ({svc or site})",
                    "DNS seen recently (no bandwidth counter)",
                    service=svc,
                )
        elif svc in _SOCIAL_SCROLL_SERVICES:
            if avg_dl_bps >= 120_000 or peak_dl_bps >= 450_000:
                return _finish(f"social:{svc}", "Social & Chat", f"Scrolling {svc}", f"Recent {site} activity", service=svc)
        elif svc in _CHAT_SERVICES:
            if avg_dl_bps >= 35_000 or peak_dl_bps >= 120_000 or avg_ul_bps >= 25_000:
                return _finish(f"chat:{svc}", "Social & Chat", f"Chatting on {svc}", f"Recent {site} activity", service=svc)
        elif avg_dl_bps >= 40_000 or peak_dl_bps >= 180_000 or avg_ul_bps >= 25_000:
            if cat == "Work & AI" and svc == "AI / LLMs":
                return _finish(f"ai:{site}", "Work & AI", f"Using {site}", "Active AI / LLM session", service=site)
            if svc in _VIDEO_SERVICES:
                return _finish(f"browse:{svc}", "Streaming", f"Browsing {svc}", f"Low-bitrate {site} activity", service=svc)
            return _finish(f"web:{site}", cat, f"Browsing {site}", f"Active web traffic on {site}", service=svc)

    # 10. Traffic-only fallback (DNS hidden / bypassed)
    if not has_any_recent_dns or freshest is None:
        if avg_ul_bps >= 2_500_000 and avg_ul_bps >= avg_dl_bps * 1.15:
            return _finish(
                "hidden:upload",
                "Downloads",
                "Background Upload / Cloud Sync (DNS hidden)",
                f"{avg_ul_bps / 1e6:.1f} Mbps upload · device using encrypted/cached DNS",
                dns_hidden=True,
            )
        if avg_dl_bps >= 2_500_000 or peak_dl_bps >= 8_000_000:
            return _finish(
                "hidden:download",
                "Streaming",
                "Heavy Download / Sync (DNS hidden)",
                f"{avg_dl_bps / 1e6:.1f} Mbps download · device using encrypted/cached DNS",
                dns_hidden=True,
            )
        if avg_ul_bps >= 250_000 and avg_dl_bps >= 250_000:
            return _finish(
                "hidden:bidir",
                "Calls",
                "Bidirectional Transfer (DNS hidden)",
                f"{avg_dl_bps / 1e3:.0f}↓ / {avg_ul_bps / 1e3:.0f}↑ Kbps · encrypted/cached DNS",
                dns_hidden=True,
            )
        if avg_ul_bps >= 250_000:
            return _finish(
                "hidden:upload-light",
                "Downloads",
                "Background Upload / Cloud Sync (DNS hidden)",
                f"{avg_ul_bps / 1e3:.0f} Kbps upload · device using encrypted/cached DNS",
                dns_hidden=True,
            )
        if avg_dl_bps >= 500_000 or peak_dl_bps >= 1_500_000:
            return _finish(
                "hidden:active",
                "Web & Apps",
                "Active Transfer (DNS hidden)",
                f"{avg_dl_bps / 1e3:.0f} Kbps · device using encrypted/cached DNS",
                dns_hidden=True,
            )
        if avg_dl_bps >= 80_000 or peak_dl_bps >= 300_000:
            return _finish(
                "hidden:light",
                "Web & Apps",
                "Light Background / Web (DNS hidden)",
                f"{avg_dl_bps / 1e3:.0f} Kbps · device using encrypted/cached DNS",
                dns_hidden=True,
            )

    # 11. Idle / Background
    if avg_dl_bps >= 25_000 or avg_ul_bps >= 25_000:
        detail = (
            f"{avg_dl_bps / 1e3:.0f} Kbps background traffic ({freshest[1]})"
            if freshest and freshest[3] <= 120
            else f"{avg_dl_bps / 1e3:.0f} Kbps background traffic"
        )
        return _finish("bg:sync", "Idle", "Background Sync", detail)
    return _finish("idle", "Idle", "Idle", "Connected with minimal traffic")


_HIGH_INTENSITY_SERVICES = frozenset({
    "Netflix",
    "YouTube",
    "Prime Video",
    "Disney+ / Hulu",
    "Twitch",
    "Steam",
    "Xbox / Game Pass",
    "PlayStation",
    "Epic Games",
    "Riot Games",
    "TikTok",
})
_MEDIUM_INTENSITY_SERVICES = frozenset({
    "Spotify",
    "YouTube Music",
    "Discord",
    "Zoom",
    "Instagram",
    "Reddit",
    "Meta / Facebook",
})
_LIGHT_CHAT_SERVICES = frozenset({"WhatsApp", "Telegram", "Snapchat"})


def attribute_device_traffic(
    *,
    d_dl_bytes: float,
    d_ul_bytes: float,
    dl_bps: float,
    ul_bps: float,
    dt: float,
    recent_queries: list[dict[str, Any]],
    activity: dict[str, Any] | None,
    now: float,
    local_connections: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Attribute a device's tick bytes & live rate across active websites/services."""
    if d_dl_bytes + d_ul_bytes <= 0.0 and dl_bps + ul_bps <= 0.0:
        return []

    candidates: dict[str, tuple[str, str, float]] = {}  # site -> (service, category, min_age)
    has_any_dns_120s = False

    for q in recent_queries:
        ts = float(q.get("ts") or 0.0)
        age = max(0.0, now - ts)
        if age <= 120.0:
            has_any_dns_120s = True
        if age > 180.0:
            continue
        cleaned = clean_visited_site(q.get("domain", ""), q.get("service", ""))
        if cleaned is None:
            continue
        site, svc, cat = cleaned
        if cat == "System":
            continue
        prev = candidates.get(site)
        if prev is None or age < prev[2]:
            candidates[site] = (svc, cat, age)

    if not candidates and local_connections:
        for conn in local_connections:
            cleaned = clean_visited_site(conn.get("host", ""), conn.get("service", ""))
            if cleaned is None:
                continue
            site, svc, cat = cleaned
            if cat == "System":
                continue
            if site not in candidates:
                candidates[site] = (svc, cat, 10.0)

    if not candidates:
        if has_any_dns_120s:
            return [{
                "site": "background-os",
                "service": "Background / OS Updates",
                "category": "System",
                "dl_bytes": d_dl_bytes,
                "ul_bytes": d_ul_bytes,
                "dl_bps": dl_bps,
                "ul_bps": ul_bps,
                "active_sec": dt,
            }]
        return [{
            "site": "encrypted-dns",
            "service": "Encrypted DNS / Unattributed",
            "category": "Web & Apps",
            "dl_bytes": d_dl_bytes,
            "ul_bytes": d_ul_bytes,
            "dl_bps": dl_bps,
            "ul_bps": ul_bps,
            "active_sec": dt,
        }]

    act_service = activity.get("service") if activity else None
    act_category = activity.get("category") if activity else None
    boost_active = act_category in ("Streaming", "Downloads", "Gaming", "Calls")

    scored: list[tuple[float, str, str, str]] = []
    for site, (svc, cat, age) in candidates.items():
        if svc in _HIGH_INTENSITY_SERVICES:
            base = 4.0
        elif svc in _MEDIUM_INTENSITY_SERVICES:
            base = 1.5
        elif svc in _LIGHT_CHAT_SERVICES:
            base = 0.6
        else:
            base = 1.0
        weight = base * (1.0 / (1.0 + age / 45.0))
        if boost_active and act_service and svc == act_service:
            weight *= 3.0
        scored.append((weight, site, svc, cat))

    scored.sort(key=lambda x: -x[0])
    top = scored[:5]
    total_w = sum(x[0] for x in top) or 1.0

    return [
        {
            "site": site,
            "service": svc,
            "category": cat,
            "dl_bytes": d_dl_bytes * (w / total_w),
            "ul_bytes": d_ul_bytes * (w / total_w),
            "dl_bps": dl_bps * (w / total_w),
            "ul_bps": ul_bps * (w / total_w),
            "active_sec": dt * (w / total_w),
        }
        for w, site, svc, cat in top
    ]

