"""DNS Shield filtering engine: Household Ad & Tracker Blocker + Per-Device App/Site Rules."""

from __future__ import annotations

import ipaddress
import re
import threading
import time
from pathlib import Path
from typing import Any

import requests

STEVENBLACK_HOSTS_URL = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"

APP_BLOCK_CATALOG: list[dict[str, Any]] = [
    {
        "id": "youtube",
        "label": "YouTube",
        "category": "Video & Streaming",
        "domains": ("youtube.com", "youtu.be", "googlevideo.com", "ytimg.com", "youtubei.googleapis.com", "yt3.ggpht.com"),
    },
    {
        "id": "tiktok",
        "label": "TikTok",
        "category": "Video & Streaming",
        "domains": ("tiktok.com", "tiktokv.com", "tiktokcdn.com", "tiktokcdn-us.com", "musical.ly", "byteoversea.com"),
    },
    {
        "id": "netflix",
        "label": "Netflix",
        "category": "Video & Streaming",
        "domains": ("netflix.com", "nflxvideo.net", "nflximg.net", "nflximg.com", "nflxso.net"),
    },
    {
        "id": "twitch",
        "label": "Twitch",
        "category": "Video & Streaming",
        "domains": ("twitch.tv", "ttvnw.net", "jtvnw.net"),
    },
    {
        "id": "instagram",
        "label": "Instagram",
        "category": "Social & Chat",
        "domains": ("instagram.com", "cdninstagram.com", "ig.me", "igcdn.com", "igsonar.com", "instagram.c10r.facebook.com"),
        "substring_suffixes": (("instagram", ".fbcdn.net"), ("instagram", ".facebook.com")),
    },
    {
        "id": "facebook",
        "label": "Facebook",
        "category": "Social & Chat",
        "domains": ("facebook.com", "fbcdn.net", "fbsbx.com", "fb.com", "messenger.com"),
    },
    {
        "id": "snapchat",
        "label": "Snapchat",
        "category": "Social & Chat",
        "domains": ("snapchat.com", "sc-cdn.net", "snapkit.co", "snap-dev.net"),
    },
    {
        "id": "reddit",
        "label": "Reddit",
        "category": "Social & Chat",
        "domains": ("reddit.com", "redd.it", "redditmedia.com", "redditstatic.com"),
    },
    {
        "id": "twitter",
        "label": "X / Twitter",
        "category": "Social & Chat",
        "domains": ("x.com", "twitter.com", "twimg.com", "t.co"),
    },
    {
        "id": "discord",
        "label": "Discord",
        "category": "Social & Chat",
        "domains": ("discord.com", "discordapp.com", "discord.gg", "discordapp.net", "discord.media"),
    },
    {
        "id": "roblox",
        "label": "Roblox",
        "category": "Gaming",
        "domains": ("roblox.com", "rbxcdn.com", "robloxlabs.com"),
    },
    {
        "id": "steam",
        "label": "Steam",
        "category": "Gaming",
        "domains": ("steampowered.com", "steamcommunity.com", "steamcontent.com", "steamstatic.com", "steamserver.net"),
    },
    {
        "id": "riot",
        "label": "Riot / Valorant / LoL",
        "category": "Gaming",
        "domains": ("riotgames.com", "riotcdn.net", "playvalorant.com", "valorant.com", "leagueoflegends.com", "pvp.net"),
    },
    {
        "id": "epic",
        "label": "Epic / Fortnite",
        "category": "Gaming",
        "domains": ("epicgames.com", "fortnite.com", "fn.gg", "unrealengine.com"),
    },
    {
        "id": "gaming_mobile",
        "label": "Mobile Games (PUBG/Brawl/CR)",
        "category": "Gaming",
        "domains": ("pubgmobile.com", "igamecj.com", "proximabeta.com", "brawlstars.com", "brawlstarsgame.com", "clashroyale.com", "clashofclans.com", "supercell.com"),
    },
    {
        "id": "adult",
        "label": "Adult Content",
        "category": "Safety",
        "domains": ("pornhub.com", "xvideos.com", "xnxx.com", "xhamster.com", "redtube.com", "youporn.com", "onlyfans.com", "chaturbate.com", "brazzers.com"),
    },
    {
        "id": "gambling",
        "label": "Gambling & Betting",
        "category": "Safety",
        "domains": ("bet365.com", "draftkings.com", "fanduel.com", "stake.com", "betway.com", "1xbet.com", "pokerstars.com", "bovada.lv", "roobet.com"),
    },
]

APP_CATALOG_BY_ID: dict[str, dict[str, Any]] = {a["id"]: a for a in APP_BLOCK_CATALOG}

# High-precision ad, tracker, mobile ad SDK, and Smart TV telemetry domains.
# Intentionally avoids breaking Google Search, YouTube playback, WhatsApp, or banking.
BUILTIN_AD_DOMAINS: frozenset[str] = frozenset({
    # Google / DoubleClick ads & telemetry
    "doubleclick.net",
    "googleadservices.com",
    "googlesyndication.com",
    "googletagmanager.com",
    "googletagservices.com",
    "google-analytics.com",
    "adservice.google.com",
    "pagead2.googlesyndication.com",
    "tpc.googlesyndication.com",
    "adsensecustomsearchads.com",
    "app-measurement.com",
    "crashlytics.com",
    "firebase-logging.googleapis.com",
    "firebaselogging-pa.googleapis.com",
    # Meta / TikTok / Snap / Twitter / Reddit / Pinterest ads & pixels
    "an.facebook.com",
    "pixel.facebook.com",
    "analytics.tiktok.com",
    "ads-api.tiktok.com",
    "ads-sg.tiktok.com",
    "business-api.tiktok.com",
    "log-va.tiktokv.com",
    "mon.byteoversea.com",
    "tr.snapchat.com",
    "usc.adserver.snapads.com",
    "ads-api.twitter.com",
    "analytics.twitter.com",
    "ads.twitter.com",
    "alb.reddit.com",
    "events.redditmedia.com",
    "ct.pinterest.com",
    "ads.linkedin.com",
    "px.ads.linkedin.com",
    # Amazon / Microsoft / Apple / Yahoo ad networks
    "aax.amazon-adsystem.com",
    "aax-eu.amazon-adsystem.com",
    "amazon-adsystem.com",
    "adtago.s3.amazonaws.com",
    "ads.msn.com",
    "adnxs.com",
    "adnxs-simple.com",
    "advertising.com",
    "ads.yahoo.com",
    "gemini.yahoo.com",
    "iadsdk.apple.com",
    "metrics.icloud.com",
    "iad.apple.com",
    # Programmatic ad exchanges & trackers
    "criteo.com",
    "criteo.net",
    "taboola.com",
    "outbrain.com",
    "outbrainimg.com",
    "pubmatic.com",
    "rubiconproject.com",
    "openx.net",
    "casalemedia.com",
    "indexww.com",
    "bidswitch.net",
    "sharethrough.com",
    "triplelift.com",
    "smartadserver.com",
    "adform.net",
    "quantserve.com",
    "scorecardresearch.com",
    "sb.scorecardresearch.com",
    "omtrdc.net",
    "demdex.net",
    "2o7.net",
    "krxd.net",
    "bluekai.com",
    "rlcdn.com",
    "adsrvr.org",
    "mathtag.com",
    "turn.com",
    "revcontent.com",
    "mgid.com",
    "zergnet.com",
    "zemanta.com",
    "teads.tv",
    "spotxchange.com",
    "media.net",
    "adcolony.com",
    "applovin.com",
    "applvn.com",
    "vungle.com",
    "unityads.unity3d.com",
    "mopub.com",
    "inmobi.com",
    "chartboost.com",
    "ironsrc.com",
    "supersonicads.com",
    "fyber.com",
    "liftoff.io",
    "tapjoy.com",
    "braze.com",
    "branch.io",
    "app.link",
    "appsflyer.com",
    "adjust.com",
    "kochava.com",
    "singular.net",
    "mixpanel.com",
    "amplitude.com",
    "segment.io",
    "segment.com",
    "hotjar.com",
    "fullstory.com",
    "clarity.ms",
    "bugsnag.com",
    "sentry.io",
    "newrelic.com",
    "nr-data.net",
    "datadoghq-browser-agent.com",
    "chartbeat.com",
    "chartbeat.net",
    # Smart TV & OEM telemetry/ads
    "samsungads.com",
    "gpm.samsungqbe.com",
    "osb-apps.samsungqbe.com",
    "lgad.cjpowercast.com",
    "ngfts.lge.com",
    "ad.lgappstv.com",
    "ibs.lgappstv.com",
    "events.data.microsoft.com",
    "telemetry.microsoft.com",
    "watson.telemetry.microsoft.com",
    "ad.doubleclick.net",
    "stats.g.doubleclick.net",
    "admob.com",
    "adtrafficquality.google",
    "4dvertible.com",
    "1rx.io",
    "pangle.io",
    "rayjump.com",
    "bidmachine.io",
    "inner-active.mobi",
    "appsflyersdk.com",
    "mediation.unity3d.com",
    "moloco.com",
    "iads.unity3d.com",
    "tiktokpangle.us",
    "i18n-pglstatp.com",
    "mtgglobals.com",
    "dengage.com",
    "storyly.io",
    "malliq-api.com",
    "iterable.com",
    "rudderlabs.com",
    "emarsys.net",
    "browser-intake-datadoghq.eu",
    "datadoghq.eu",
    "logsanalytics.net",
    "snplow.net",
    "crazyegg.com",
    "personaclick.com",
    "dataroid.com",
    "braze-images.com",
    "mwm-bs.com",
    "appcenter.ms",
    "shipbook.io",
    "analytics.us.tiktok.com",
})

# High-precision Smart TV, OS, GPU, and app telemetry domains used by Spy-O-Meter
# and per-device "Block Trackers" mode.
STRICT_TELEMETRY_DOMAINS: frozenset[str] = frozenset({
    # Smart TV / CTV telemetry & ads
    "ter-jrnl-me.vidaahub.com",
    "exc-jrnl-me.vidaahub.com",
    "rsc-mntz.vidaahub.com",
    "recommend-ui-me.vidaahub.com",
    "sttc-az-recommend-ui.vidaahub.com",
    "trackedevt.1rx.io",
    "1rx.io",
    "4dvertible.com",
    "samsungads.com",
    "gpm.samsungqbe.com",
    "osb-apps.samsungqbe.com",
    "lgad.cjpowercast.com",
    "ad.lgappstv.com",
    "ibs.lgappstv.com",
    "ngfts.lge.com",
    "scribe.logs.roku.com",
    "cooper.logs.roku.com",
    "samba.tv",
    # OS, GPU & OEM telemetry
    "events.telemetry.data.nvidia.com",
    "telemetry.nvidia.com",
    "events.data.microsoft.com",
    "telemetry.microsoft.com",
    "watson.telemetry.microsoft.com",
    "self.events.data.microsoft.com",
    "pipe.aria.microsoft.com",
    "browser.events.data.msn.com",
    "metrics.icloud.com",
    "xp.apple.com",
    "iadsdk.apple.com",
    "iad.apple.com",
    "lbs-samsung.swypeconnect.com",
    "diagmon-serviceapi.samsungdm.com",
    "odm.samsungcloud.com",
    "data.mistat.xiaomi.com",
    "tracking.miui.com",
    "metrics.data.hicloud.com",
    # Mobile & app analytics / crash / attribution SDKs
    "firebaselogging.googleapis.com",
    "firebaselogging-pa.googleapis.com",
    "firebase-logging.googleapis.com",
    "crashlyticsreports-pa.googleapis.com",
    "crashlytics.com",
    "app-measurement.com",
    "analytics.us.tiktok.com",
    "analytics.tiktok.com",
    "log-va.tiktokv.com",
    "mon.byteoversea.com",
    "mixpanel.com",
    "amplitude.com",
    "segment.io",
    "segment.com",
    "adjust.com",
    "appsflyer.com",
    "appsflyersdk.com",
    "braze.com",
    "branch.io",
    "hotjar.com",
    "fullstory.com",
    "clarity.ms",
    "sentry.io",
    "bugsnag.com",
    "newrelic.com",
    "nr-data.net",
    "datadoghq.eu",
    "browser-intake-datadoghq.eu",
    "datadoghq-browser-agent.com",
    "rudderlabs.com",
    "snplow.net",
    "logsanalytics.net",
    "dataroid.com",
    "dengage.com",
    "personaclick.com",
    "storyly.io",
})

_SMART_TV_TRACKER_DOMAINS: frozenset[str] = frozenset({
    "ter-jrnl-me.vidaahub.com",
    "exc-jrnl-me.vidaahub.com",
    "rsc-mntz.vidaahub.com",
    "recommend-ui-me.vidaahub.com",
    "sttc-az-recommend-ui.vidaahub.com",
    "trackedevt.1rx.io",
    "1rx.io",
    "4dvertible.com",
    "samsungads.com",
    "gpm.samsungqbe.com",
    "osb-apps.samsungqbe.com",
    "lgad.cjpowercast.com",
    "ad.lgappstv.com",
    "ibs.lgappstv.com",
    "ngfts.lge.com",
    "scribe.logs.roku.com",
    "cooper.logs.roku.com",
    "samba.tv",
})

_OS_TELEMETRY_DOMAINS: frozenset[str] = frozenset({
    "events.telemetry.data.nvidia.com",
    "telemetry.nvidia.com",
    "events.data.microsoft.com",
    "telemetry.microsoft.com",
    "watson.telemetry.microsoft.com",
    "self.events.data.microsoft.com",
    "pipe.aria.microsoft.com",
    "browser.events.data.msn.com",
    "metrics.icloud.com",
    "xp.apple.com",
    "iadsdk.apple.com",
    "iad.apple.com",
    "lbs-samsung.swypeconnect.com",
    "diagmon-serviceapi.samsungdm.com",
    "odm.samsungcloud.com",
    "data.mistat.xiaomi.com",
    "tracking.miui.com",
    "metrics.data.hicloud.com",
})

_APP_ANALYTICS_DOMAINS: frozenset[str] = frozenset({
    "firebaselogging.googleapis.com",
    "firebaselogging-pa.googleapis.com",
    "firebase-logging.googleapis.com",
    "crashlyticsreports-pa.googleapis.com",
    "crashlytics.com",
    "app-measurement.com",
    "analytics.us.tiktok.com",
    "analytics.tiktok.com",
    "log-va.tiktokv.com",
    "mon.byteoversea.com",
    "mixpanel.com",
    "amplitude.com",
    "segment.io",
    "segment.com",
    "adjust.com",
    "appsflyer.com",
    "appsflyersdk.com",
    "braze.com",
    "branch.io",
    "hotjar.com",
    "fullstory.com",
    "clarity.ms",
    "sentry.io",
    "bugsnag.com",
    "newrelic.com",
    "nr-data.net",
    "datadoghq.eu",
    "browser-intake-datadoghq.eu",
    "datadoghq-browser-agent.com",
    "rudderlabs.com",
    "snplow.net",
    "logsanalytics.net",
    "dataroid.com",
    "dengage.com",
    "personaclick.com",
    "storyly.io",
    "google-analytics.com",
    "googletagmanager.com",
    "quantserve.com",
    "scorecardresearch.com",
    "sb.scorecardresearch.com",
    "omtrdc.net",
    "demdex.net",
    "2o7.net",
    "krxd.net",
    "bluekai.com",
    "rlcdn.com",
    "chartbeat.com",
    "chartbeat.net",
    "crazyegg.com",
    "mwm-bs.com",
    "appcenter.ms",
    "shipbook.io",
})

_BT_TRACKER_DOMAINS: frozenset[str] = frozenset({
    "opentracker.io",
    "tracker.0x7c0.com",
    "tracker.tamersunion.org",
    "exodus.desync.com",
    "open.free-tracker.ga",
    "p4p.arenabg.com",
})

_TRACKER_PREFIXES: tuple[str, ...] = (
    "telemetry.",
    "events.telemetry.",
    "analytics.",
    "adservice.",
    "pixel.",
    "metrics.",
    "trackedevt.",
    "crashlytics.",
)

_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def normalize_domain(raw: str) -> str:
    """Normalize a user-supplied domain/URL into a bare lowercase hostname, or '' if invalid."""
    s = (raw or "").strip().lower()
    if not s:
        return ""
    if "://" in s:
        s = s.split("://", 1)[1]
    s = s.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if ":" in s:
        s = s.split(":", 1)[0]
    s = s.lstrip("*.").strip(".")
    if not s or len(s) > 253 or "." not in s or s in ("localhost", "local.lan"):
        return ""
    try:
        ipaddress.ip_address(s)
        return ""
    except ValueError:
        pass
    labels = s.split(".")
    if any(not _DOMAIN_LABEL_RE.match(lbl) for lbl in labels):
        return ""
    return s


_AD_NETWORK_RULES: tuple[tuple[tuple[str, ...], str], ...] = (
    (("googleadservices.com", "adclick.g.doubleclick.net", "clickserve.dartsearch.net"), "Google Ads / Click Redirect"),
    (
        (
            "doubleclick.net",
            "googlesyndication.com",
            "adservice.google.com",
            "admob.com",
            "adtrafficquality.google",
            "adsensecustomsearchads.com",
            "googletagservices.com",
            "googletagmanager.com",
            "google-analytics.com",
        ),
        "Google Ads / DoubleClick",
    ),
    (("app-measurement.com", "crashlytics.com", "crashlyticsreports-pa.googleapis.com", "firebaselogging.googleapis.com", "firebase-logging.googleapis.com", "firebaselogging-pa.googleapis.com"), "Google / Firebase Telemetry"),
    (("an.facebook.com", "pixel.facebook.com", "facebook.com", "fbcdn.net"), "Meta Ads / Pixel"),
    (("tiktok.com", "tiktokv.com", "byteoversea.com", "analytics.us.tiktok.com", "tiktokpangle.us", "i18n-pglstatp.com"), "TikTok Ads / Tracker"),
    (("snapads.com", "tr.snapchat.com"), "Snapchat Ads"),
    (("ads-api.twitter.com", "analytics.twitter.com", "ads.twitter.com", "ads.x.com"), "X / Twitter Ads"),
    (("alb.reddit.com", "events.redditmedia.com"), "Reddit Ads"),
    (("ct.pinterest.com",), "Pinterest Ads"),
    (("ads.linkedin.com", "px.ads.linkedin.com"), "LinkedIn Ads"),
    (("amazon-adsystem.com", "adtago.s3.amazonaws.com"), "Amazon Ads"),
    (
        (
            "ads.msn.com",
            "adnxs.com",
            "adnxs-simple.com",
            "clarity.ms",
            "events.data.microsoft.com",
            "telemetry.microsoft.com",
            "watson.telemetry.microsoft.com",
        ),
        "Microsoft / Xandr Ads",
    ),
    (("advertising.com", "ads.yahoo.com", "gemini.yahoo.com"), "Yahoo Ads"),
    (("iadsdk.apple.com", "iad.apple.com", "metrics.icloud.com"), "Apple Ads / Metrics"),
    (("taboola.com",), "Taboola Native Ads"),
    (("outbrain.com", "outbrainimg.com"), "Outbrain Native Ads"),
    (("criteo.com", "criteo.net"), "Criteo Retargeting"),
    (("applovin.com", "applvn.com"), "AppLovin Mobile Ads"),
    (("unityads.unity3d.com", "iads.unity3d.com"), "Unity Mobile Ads"),
    (("ironsrc.com", "supersonicads.com"), "IronSource Mobile Ads"),
    (("vungle.com", "adcolony.com", "inmobi.com", "chartboost.com", "fyber.com", "liftoff.io", "tapjoy.com", "mopub.com", "pangle.io", "rayjump.com", "bidmachine.io", "inner-active.mobi", "mediation.unity3d.com", "moloco.com", "mtgglobals.com"), "Mobile App Ads"),
    (("dengage.com", "storyly.io", "malliq-api.com", "iterable.com", "emarsys.net", "braze-images.com", "personaclick.com"), "Marketing / In-App Ads"),
    (("appsflyer.com", "appsflyersdk.com", "adjust.com", "branch.io", "app.link", "kochava.com", "singular.net", "braze.com"), "Ad Attribution / Redirect"),
    (("samsungads.com", "samsungqbe.com"), "Samsung Smart TV Ads"),
    (("swypeconnect.com", "samsungdm.com", "odm.samsungcloud.com"), "Samsung Telemetry"),
    (("lgappstv.com", "cjpowercast.com", "ngfts.lge.com"), "LG Smart TV Ads"),
    (("ter-jrnl-me.vidaahub.com", "exc-jrnl-me.vidaahub.com", "rsc-mntz.vidaahub.com", "recommend-ui-me.vidaahub.com", "sttc-az-recommend-ui.vidaahub.com"), "VIDAA Smart TV Telemetry"),
    (("logs.roku.com", "samba.tv"), "Roku / Samba TV Telemetry"),
    (("4dvertible.com", "1rx.io"), "Smart TV / CTV Ads"),
    (("telemetry.data.nvidia.com", "telemetry.nvidia.com"), "NVIDIA Telemetry"),
    (("data.mistat.xiaomi.com", "tracking.miui.com", "metrics.data.hicloud.com"), "Xiaomi / Huawei Telemetry"),
    (
        (
            "pubmatic.com",
            "rubiconproject.com",
            "openx.net",
            "casalemedia.com",
            "indexww.com",
            "bidswitch.net",
            "sharethrough.com",
            "triplelift.com",
            "smartadserver.com",
            "adform.net",
            "adsrvr.org",
            "mathtag.com",
            "turn.com",
            "media.net",
            "teads.tv",
            "spotxchange.com",
            "revcontent.com",
            "mgid.com",
            "zergnet.com",
            "zemanta.com",
        ),
        "Programmatic Ad Exchange",
    ),
    (
        (
            "quantserve.com",
            "scorecardresearch.com",
            "omtrdc.net",
            "demdex.net",
            "2o7.net",
            "krxd.net",
            "bluekai.com",
            "rlcdn.com",
            "mixpanel.com",
            "amplitude.com",
            "segment.io",
            "segment.com",
            "hotjar.com",
            "fullstory.com",
            "bugsnag.com",
            "sentry.io",
            "newrelic.com",
            "nr-data.net",
            "datadoghq-browser-agent.com",
            "chartbeat.com",
            "chartbeat.net",
            "rudderlabs.com",
            "browser-intake-datadoghq.eu",
            "datadoghq.eu",
            "logsanalytics.net",
            "snplow.net",
            "crazyegg.com",
            "dataroid.com",
            "mwm-bs.com",
            "appcenter.ms",
            "shipbook.io",
        ),
        "Analytics / Tracker",
    ),
)

_SECOND_LEVEL_TLDS = frozenset({"co", "com", "org", "net", "gov", "edu", "ac"})


def classify_ad_network(domain: str) -> str:
    """Return a human-readable ad network, click-redirect, or root domain label."""
    d = (domain or "").lower().strip(".")
    if not d:
        return "Ad / Tracker"
    for suffixes, label in _AD_NETWORK_RULES:
        for s in suffixes:
            if d == s or d.endswith("." + s):
                return label
    parts = [p for p in d.split(".") if p]
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in _SECOND_LEVEL_TLDS:
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return d or "Ad / Tracker"


def parse_hosts_text(text: str) -> frozenset[str]:
    """Parse standard 0.0.0.0 / 127.0.0.1 hosts-file text into a frozenset of domains."""
    domains: set[str] = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "#" in line:
            line = line.split("#", 1)[0].strip()
        parts = line.split()
        if len(parts) < 2 or parts[0] not in ("0.0.0.0", "127.0.0.1"):
            continue
        dom = parts[1].lower().strip(".")
        if not dom or dom in ("localhost", "localhost.localdomain", "local", "broadcasthost", "0.0.0.0"):
            continue
        if "." in dom:
            domains.add(dom)
    return frozenset(domains)


def _matches_set(domain: str, domain_set: frozenset[str] | set[str]) -> bool:
    """Fast O(labels) exact + subdomain suffix lookup."""
    if not domain or not domain_set:
        return False
    cur = domain
    while cur:
        if cur in domain_set:
            return True
        idx = cur.find(".")
        if idx < 0:
            break
        cur = cur[idx + 1 :]
    return False


def is_builtin_ad_domain(domain: str) -> bool:
    """Return True if domain (or its parent) is in the built-in ad/tracker list."""
    d = (domain or "").lower().strip(".")
    return _matches_set(d, BUILTIN_AD_DOMAINS)


def classify_tracker_domain(
    domain: str,
    extra_ad_domains: frozenset[str] | None = None,
) -> dict[str, str] | None:
    """Classify a domain as a tracker/telemetry/ad host for Spy-O-Meter, or None if benign."""
    d = (domain or "").lower().strip(".")
    if not d or "." not in d:
        return None
    if d.endswith((".in-addr.arpa", ".ip6.arpa", ".local", ".home", ".ntp.org")):
        return None
    if d.startswith("tracker.") or ".tracker." in d or _matches_set(d, _BT_TRACKER_DOMAINS):
        return None

    matched = False
    if _matches_set(d, STRICT_TELEMETRY_DOMAINS) or _matches_set(d, BUILTIN_AD_DOMAINS):
        matched = True
    elif extra_ad_domains and _matches_set(d, extra_ad_domains):
        matched = True
    elif d.startswith(_TRACKER_PREFIXES):
        matched = True

    if not matched:
        return None

    if _matches_set(d, _SMART_TV_TRACKER_DOMAINS):
        category = "Smart TV / CTV"
    elif _matches_set(d, _OS_TELEMETRY_DOMAINS) or d.startswith(("telemetry.", "events.telemetry.")):
        category = "OS & Device Telemetry"
    elif _matches_set(d, _APP_ANALYTICS_DOMAINS) or d.startswith(("analytics.", "crashlytics.")):
        category = "App Analytics & SDKs"
    else:
        category = "Ad Networks"

    return {
        "category": category,
        "network": classify_ad_network(d),
    }


def compute_privacy_grade(
    total_queries: int,
    tracker_queries: int,
    blocked_tracker_queries: int,
    unique_leaked_trackers: int,
) -> dict[str, Any]:
    """Compute A+..F privacy score & grade from total vs. unblocked tracker queries."""
    if total_queries < 5:
        return {"score": None, "grade": "—", "label": "Insufficient data"}
    leaked = max(0, tracker_queries - blocked_tracker_queries)
    leak_pct = (leaked / total_queries) * 100.0
    penalty = min(85.0, leak_pct * 2.2) + min(15.0, unique_leaked_trackers * 1.2)
    score = max(0, min(100, round(100.0 - penalty)))
    if score >= 95:
        grade, label = "A+", "Fortress"
    elif score >= 88:
        grade, label = "A", "Private"
    elif score >= 76:
        grade, label = "B", "Good"
    elif score >= 60:
        grade, label = "C", "Chatty"
    elif score >= 42:
        grade, label = "D", "Leaky"
    else:
        grade, label = "F", "Telemetry Flood"
    return {"score": score, "grade": grade, "label": label}


class DNSFilterEngine:
    """Thread-safe DNS query filter for Household Ad Blocker + Per-Device App/Site Rules."""

    def __init__(self, cache_path: Path) -> None:
        self.cache_path = cache_path
        self._lock = threading.Lock()
        self._adblock_enabled = False
        self._ip_to_mac: dict[str, str] = {}
        self._global_allow: frozenset[str] = frozenset()
        self._global_block: frozenset[str] = frozenset()
        self._device_custom_block: dict[str, frozenset[str]] = {}
        self._device_apps: dict[str, tuple[tuple[str, frozenset[str], tuple[tuple[str, str], ...]], ...]] = {}
        self._device_app_ids: dict[str, list[str]] = {}
        self._adblock_bypass_macs: frozenset[str] = frozenset()
        self._block_trackers_macs: frozenset[str] = frozenset()
        self._builtin_ads: frozenset[str] = BUILTIN_AD_DOMAINS
        self._cached_ads: frozenset[str] = frozenset()
        self._list_updated_at: float | None = None
        self._load_cached_list_unlocked()

    def get_cached_ad_domains(self) -> frozenset[str]:
        with self._lock:
            return self._cached_ads

    def _load_cached_list_unlocked(self) -> None:
        if not self.cache_path.exists():
            return
        try:
            text = self.cache_path.read_text(encoding="utf-8", errors="ignore")
            parsed = parse_hosts_text(text)
            if parsed:
                self._cached_ads = parsed
                self._list_updated_at = self.cache_path.stat().st_mtime
        except OSError:
            pass

    def reload_state(
        self,
        *,
        adblock_enabled: bool,
        custom_rules: list[dict[str, Any]],
        device_rules: dict[str, dict[str, Any]],
    ) -> None:
        global_allow: set[str] = set()
        global_block: set[str] = set()
        dev_block: dict[str, set[str]] = {}
        for r in custom_rules:
            dom = normalize_domain(str(r.get("domain") or ""))
            if not dom:
                continue
            scope = str(r.get("scope") or "global").strip()
            action = str(r.get("action") or "block").strip().lower()
            if action == "allow":
                global_allow.add(dom)
            elif scope.lower() == "global":
                global_block.add(dom)
            else:
                mac = scope.replace("-", ":").upper().strip()
                dev_block.setdefault(mac, set()).add(dom)

        dev_apps: dict[str, tuple[tuple[str, frozenset[str], tuple[tuple[str, str], ...]], ...]] = {}
        dev_app_ids: dict[str, list[str]] = {}
        bypass: set[str] = set()
        block_trackers: set[str] = set()
        for raw_mac, info in device_rules.items():
            mac = raw_mac.replace("-", ":").upper().strip()
            if info.get("adblock_bypass"):
                bypass.add(mac)
            if info.get("block_trackers"):
                block_trackers.add(mac)
            app_ids = [a for a in (info.get("blocked_apps") or []) if a in APP_CATALOG_BY_ID]
            if app_ids:
                dev_app_ids[mac] = app_ids
                dev_apps[mac] = tuple(
                    (
                        APP_CATALOG_BY_ID[aid]["label"],
                        frozenset(APP_CATALOG_BY_ID[aid]["domains"]),
                        tuple(APP_CATALOG_BY_ID[aid].get("substring_suffixes") or ()),
                    )
                    for aid in app_ids
                )

        with self._lock:
            self._adblock_enabled = bool(adblock_enabled)
            self._global_allow = frozenset(global_allow)
            self._global_block = frozenset(global_block)
            self._device_custom_block = {k: frozenset(v) for k, v in dev_block.items()}
            self._device_apps = dev_apps
            self._device_app_ids = dev_app_ids
            self._adblock_bypass_macs = frozenset(bypass)
            self._block_trackers_macs = frozenset(block_trackers)

    def update_ip_map(self, ip_to_mac: dict[str, str]) -> None:
        clean = {
            ip.strip(): mac.replace("-", ":").upper().strip()
            for ip, mac in ip_to_mac.items()
            if ip and ip.strip() and mac and mac.strip()
        }
        with self._lock:
            self._ip_to_mac = clean

    def check_query(self, client_ip: str, domain: str) -> str | None:
        """Return a block reason string if this query must be sinkholed, or None to allow."""
        d = (domain or "").lower().strip(".")
        if not d or d.endswith((".in-addr.arpa", ".ip6.arpa", ".local")):
            return None

        with self._lock:
            mac = self._ip_to_mac.get(client_ip, "")
            g_allow = self._global_allow
            g_block = self._global_block
            d_block = self._device_custom_block.get(mac) if mac else None
            d_apps = self._device_apps.get(mac) if mac else None
            adblock_on = self._adblock_enabled and (not mac or mac not in self._adblock_bypass_macs)
            block_trackers_on = bool(mac and mac in self._block_trackers_macs)
            ad_domains = self._cached_ads if self._cached_ads else self._builtin_ads

        if _matches_set(d, g_allow):
            return None
        if d_block and _matches_set(d, d_block):
            return "Blocked (Custom)"
        if d_apps:
            for app_label, app_doms, sub_sufs in d_apps:
                if _matches_set(d, app_doms):
                    return f"Blocked ({app_label})"
                for sub, suf in sub_sufs:
                    if sub in d and d.endswith(suf):
                        return f"Blocked ({app_label})"
        if _matches_set(d, g_block):
            return "Blocked (Custom)"
        if block_trackers_on and (
            _matches_set(d, STRICT_TELEMETRY_DOMAINS)
            or _matches_set(d, self._builtin_ads)
            or _matches_set(d, ad_domains)
        ):
            return "Blocked (Tracker)"
        if adblock_on and _matches_set(d, ad_domains):
            return "Blocked (Ad)"
        return None

    def download_stevenblack_list(self) -> dict[str, Any]:
        """Fetch StevenBlack unified hosts list and cache it atomically."""
        try:
            resp = requests.get(STEVENBLACK_HOSTS_URL, timeout=25)
            resp.raise_for_status()
            parsed = parse_hosts_text(resp.text)
            if len(parsed) < 1000:
                return {"ok": False, "error": "Downloaded blocklist was unexpectedly small"}
            tmp = self.cache_path.with_suffix(".tmp")
            tmp.write_text(resp.text, encoding="utf-8")
            tmp.replace(self.cache_path)
            now = time.time()
            with self._lock:
                self._cached_ads = parsed
                self._list_updated_at = now
            return {"ok": True, "count": len(parsed), "updated_at": now}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def get_device_rule_summary(self, mac: str) -> dict[str, Any]:
        clean = mac.replace("-", ":").upper().strip()
        with self._lock:
            app_ids = list(self._device_app_ids.get(clean, []))
            custom_domains = sorted(self._device_custom_block.get(clean, ()))
            bypass = clean in self._adblock_bypass_macs
            block_trackers = clean in self._block_trackers_macs
        return {
            "blocked_apps": app_ids,
            "custom_domains": custom_domains,
            "adblock_bypass": bypass,
            "block_trackers": block_trackers,
            "rule_count": len(app_ids) + len(custom_domains) + (1 if block_trackers else 0),
        }

    def status_dict(self, blocked_today: dict[str, int] | None = None) -> dict[str, Any]:
        counts = blocked_today or {"ads_today": 0, "apps_today": 0, "total_today": 0}
        with self._lock:
            using_ext = bool(self._cached_ads)
            list_size = len(self._cached_ads) if using_ext else len(self._builtin_ads)
            return {
                "adblock_enabled": self._adblock_enabled,
                "list_source": "StevenBlack Hosts" if using_ext else "Built-in Starter List",
                "list_domain_count": list_size,
                "list_updated_at": self._list_updated_at,
                "ads_blocked_today": counts.get("ads_today", 0),
                "ads_blocked_all_time": counts.get("ads_all_time", 0),
                "apps_blocked_today": counts.get("apps_today", 0),
                "total_blocked_today": counts.get("total_today", 0),
                "global_block": sorted(self._global_block),
                "global_allow": sorted(self._global_allow),
                "app_catalog": [
                    {"id": a["id"], "label": a["label"], "category": a["category"]}
                    for a in APP_BLOCK_CATALOG
                ],
            }
