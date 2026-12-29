#!/usr/bin/env python3
"""Build the single unified, OOM-safe, DNS-leak-proof Shadowrocket config (v4.5 Unified).

Outputs:
  - lazy-dns-ad.conf       (THE ONLY config: 0 policy groups, 0 background speed-test, 5 merged rules/lite/*.list tables)
  - rules/lite/*.list      (5 merged & fully deduplicated Lite RULE-SETs: DirectPriority, Reject, ProxyPriority, China, Global)
  - qrcodes/lazy-dns-ad.png (single QR code for direct scanning in Shadowrocket)
  - upstream/              (503-resilient caches for EVERY upstream source: lazy.conf, awavenue-only-ads.list,
                            sukka-microsoft-cdn.list, mirrors/*.list, supplements/*.list)
  - manifest.json          (schema v8: content-fingerprint change detection for zero daily no-op commits +
                            independent first_failure_at UTC 168h fallback tracking across all 5 upstream categories)
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RULES_DIR = ROOT / "rules"
LITE_RULES_DIR = RULES_DIR / "lite"
UPSTREAM_CACHE_DIR = ROOT / "upstream"
MIRRORS_DIR = UPSTREAM_CACHE_DIR / "mirrors"
SUPPLEMENTS_CACHE_DIR = UPSTREAM_CACHE_DIR / "supplements"
AWAVENUE_CACHE_PATH = UPSTREAM_CACHE_DIR / "awavenue-only-ads.list"
SUKKA_MS_CACHE_PATH = UPSTREAM_CACHE_DIR / "sukka-microsoft-cdn.list"
QR_DIR = ROOT / "qrcodes"
TMP_DIR = ROOT / "tmp"

ADBLOCK_HARD_MIN = 500
ADBLOCK_MAX_SHRINK_PCT = 20.0
SUKKA_MS_HARD_MIN = 20

REPO_RAW_BASE = "https://raw.githubusercontent.com/ArunQuan/shadowrocket-rules-auto/main"

UPSTREAM_LAZY = "https://johnshall.github.io/Shadowrocket-ADBlock-Rules-Forever/lazy.conf"
SUKKA_MICROSOFT_CDN = "https://ruleset.skk.moe/List/non_ip/microsoft_cdn.conf"
AWAVENUE_ONLY_ADS_RULESET = (
    "https://raw.githubusercontent.com/TG-Twilight/AWAvenue-Ads-Rule/main/Filters/"
    "AWAvenue-Ads-Rule-Surge-RULE-SET-Only.Ads.list"
)

ACL4SSR_CHINA_DOMAIN = "https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/ChinaDomain.list"
ACL4SSR_PROXY_LITE = "https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/ProxyLite.list"
ACL4SSR_GFW = "https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/ProxyGFWlist.list"
GFWLIST_URL = "https://raw.githubusercontent.com/gfwlist/gfwlist/master/gfwlist.txt"

PROXY_DOH = "https://1.1.1.1/dns-query#proxy,https://8.8.8.8/dns-query#proxy"
PROXY_FALLBACK_DOH = "https://8.8.8.8/dns-query#proxy,https://1.1.1.1/dns-query#proxy"
CN_DOH = "223.5.5.5,119.29.29.29,https://223.5.5.5/dns-query"

PRIVATE_IP_RULESET_LINES = [
    "IP-CIDR,127.0.0.0/8,no-resolve",
    "IP-CIDR,10.0.0.0/8,no-resolve",
    "IP-CIDR,172.16.0.0/12,no-resolve",
    "IP-CIDR,192.168.0.0/16,no-resolve",
    "IP-CIDR,100.64.0.0/10,no-resolve",
    "IP-CIDR,169.254.0.0/16,no-resolve",
    "IP-CIDR6,::1/128,no-resolve",
    "IP-CIDR6,fc00::/7,no-resolve",
    "IP-CIDR6,fe80::/10,no-resolve",
    # iOS connectivity/NTP compatibility & verified domestic CN gaming update/download domains
    "DOMAIN,captive.apple.com",
    "DOMAIN,time.apple.com",
    "DOMAIN,dcn01.ps5.update.playstation.net",
    "DOMAIN-SUFFIX,csgo.wmsj.cn",
    "DOMAIN-SUFFIX,dota2.wmsj.cn",
    "DOMAIN-SUFFIX,wmsjsteam.com",
]

# Local LAN & router domains resolved via system DNS (avoids sending private hostnames to public 223.5.5.5)
LAN_SYSTEM_DNS_HOSTS = (
    "captive.apple.com",
    "time.apple.com",
    "miwifi.com",
    "tplogin.cn",
    "router.asus.com",
    "*.lan",
    "*.home.arpa",
    "*.internal",
    "*.localdomain",
)

# Verified domestic Microsoft update & Office CDN domains ONLY (shared infra msecnd.net / s-msedge.net intentionally omitted)
MICROSOFT_CN_CORE_DOMAINS = [
    "windowsupdate.com",
    "update.microsoft.com",
    "download.microsoft.com",
    "download.windowsupdate.com",
    "dl.delivery.mp.microsoft.com",
    "tlu.dl.delivery.mp.microsoft.com",
    "officecdn.microsoft.com",
    "officecdnmac.microsoft.com",
    "officecdn-microsoft-com.akamaized.net",
    "storeedgefd.dsx.mp.microsoft.com",
    "msftconnecttest.com",
    "msftncsi.com",
    "cn.bing.com",
]

# Guaranteed core overseas priority rules (100% aligned with Windows Auto-v4.6 OVERSEAS_CORE_SUPPLEMENT_DOMAINS)
OVERSEAS_PRIORITY_INLINE_RULES = [
    "DOMAIN-SUFFIX,google.cn",
    "DOMAIN-SUFFIX,g.cn",
    "DOMAIN-SUFFIX,appstore.com",
    "DOMAIN-SUFFIX,cdn-apple-mapkit.com",
    "DOMAIN-SUFFIX,capcut.com",
    "DOMAIN-SUFFIX,capcutapi.com",
    "DOMAIN-SUFFIX,capcutapi.us",
    "DOMAIN-SUFFIX,capcutcdn-us.com",
    "DOMAIN-SUFFIX,capcutstatic.com",
    "DOMAIN-SUFFIX,tiktokmusic.app",
    "DOMAIN-SUFFIX,byteglb.com",
    "DOMAIN-SUFFIX,byteoversea.net",
    "DOMAIN,openai-api.arkoselabs.com",
    "DOMAIN-SUFFIX,grokcli.io",
    "DOMAIN-SUFFIX,grokusercontent.com",
    "DOMAIN-SUFFIX,zed.dev",
    "DOMAIN-SUFFIX,kimi.ai",
    "DOMAIN-SUFFIX,moonshot.ai",
    "DOMAIN-SUFFIX,qwen.ai",
    "DOMAIN-SUFFIX,qwenlm.ai",
    "DOMAIN-SUFFIX,minimax.io",
    "DOMAIN-SUFFIX,qoder.com",
    "DOMAIN-SUFFIX,lovart.ai",
    "DOMAIN-SUFFIX,cm.steampowered.com",
    # CN-blocked & pure-international services shadowed by upstream China.list
    "DOMAIN-SUFFIX,pikpak.me",
    "DOMAIN-SUFFIX,pikpakdrive.com",
    "DOMAIN-SUFFIX,sci-hub.ee",
    "DOMAIN-SUFFIX,picacgp.com",
    "DOMAIN-SUFFIX,binancezh.kim",
    "DOMAIN-SUFFIX,binancezh.link",
    "DOMAIN-SUFFIX,oklink.com",
    "DOMAIN-SUFFIX,hotcoin.com",
    "DOMAIN-SUFFIX,hoyoverse.com",
    "DOMAIN-SUFFIX,genshinimpact.com",
    "DOMAIN-SUFFIX,honkaistarrail.com",
    "DOMAIN-SUFFIX,honkaiimpact3.com",
    "DOMAIN-SUFFIX,zenlesszonezero.com",
    "DOMAIN-SUFFIX,yostar.net",
    "DOMAIN-SUFFIX,alibabacloud.com",
    "DOMAIN-SUFFIX,futunn.com",
    "DOMAIN-SUFFIX,moomoo.com",
    "DOMAIN-SUFFIX,tigerbrokers.com",
    "DOMAIN-SUFFIX,lbkrs.com",
    "DOMAIN-SUFFIX,gryphline.net",
    "DOMAIN-SUFFIX,skport.com",
    "DOMAIN-SUFFIX,easebar.com",
    "DOMAIN-SUFFIX,rumt-us.com",
    "DOMAIN-SUFFIX,tebex.io",
    "DOMAIN-SUFFIX,ae-rus.net",
    # High-value tech/academic overseas portals previously masked by upstream China.list
    "DOMAIN-SUFFIX,oracle.com",
    "DOMAIN-SUFFIX,jetbrains.com",
    "DOMAIN-SUFFIX,amd.com",
    "DOMAIN-SUFFIX,ieee.org",
    "DOMAIN-SUFFIX,springer.com",
    "DOMAIN-SUFFIX,nature.com",
    "DOMAIN-SUFFIX,sciencedirect.com",
    "DOMAIN-SUFFIX,worldbank.org",
]

DOMESTIC_CDN_GUARD_DOMAINS = [
    "douyinpic.com",
    "douyincdn.com",
    "douyinvod.com",
    "douyinstatic.com",
    "byteimg.com",
    "bytedance.com",
    "ibytedtos.com",
    "zjcdn.com",
    "volccdn.com",
    "volces.com",
    "pstatp.com",
    "snssdk.com",
    "kwimgs.com",
    "yximgs.com",
    "kwaicdn.com",
    "gifshow.com",
    "xhscdn.com",
    "xiaohongshu.com",
    "xhslink.com",
    "hdslb.com",
    "bilivideo.com",
    "biliapi.net",
    "qpic.cn",
    "gtimg.cn",
    "gtimg.com",
    "qlogo.cn",
    "myqcloud.com",
    "alicdn.com",
    "aliyuncs.com",
    "qbox.me",
    "qiniucdn.com",
    "clouddn.com",
    "upyun.com",
    "upaiyun.com",
    "wscdns.com",
    "wswebpic.com",
    # Domestic China AI portals & Shanghai Disney (kept strictly separate from overseas international AI portals)
    "kimi.com",
    "moonshot.cn",
    "minimaxi.com",
    "hailuoai.com",
    "shanghaidisneyresort.com",
]

FOREIGN_AD_CORE_DOMAINS = (
    "doubleclick.net",
    "doubleclick-cn.net",
    "doubleclick.cn",
    "googleadsserving.cn",
    "googlesyndication.com",
    "googleadservices.com",
    "adservice.google.com",
    "2mdn.net",
    "2mdn-cn.net",
    "admob.com",
    "admob-cn.com",
    "taboola.com",
    "outbrain.com",
    "adnxs.com",
    "adsrvr.org",
    "amazon-adsystem.com",
    "criteo.com",
    "criteo.net",
    "pubmatic.com",
    "openx.net",
    "rubiconproject.com",
    "casalemedia.com",
    "media.net",
    "unityads.unity3d.com",
    "applovin.com",
    "applvn.com",
    "vungle.com",
    "supersonicads.com",
    "ironsrc.com",
    "chartboost.com",
    "mopub.com",
    "smartadserver.com",
    "indexww.com",
    "bidswitch.net",
    "advertising.com",
    "adcolony.com",
    "inmobi.com",
    "moatads.com",
    "doubleverify.com",
    "adsafeprotected.com",
    "revcontent.com",
    "mgid.com",
    "popads.net",
    "propellerads.com",
    "exoclick.com",
)

STRICT_CN_AD_FALLBACK_EXACT = (
    "ad.12306.cn",
    "ad.qq.com",
    "adsfile.qq.com",
    "c2.gdt.qq.com",
    "pgdt.gtimg.cn",
    "ad4.sina.com.cn",
    "adbox.sina.com.cn",
    "ad.api.3g.youku.com",
    "ad.bn.netease.com",
    "ads-img-al.xhscdn.com",
    "ads-img-qc.xhscdn.com",
    "t-dsp.pinduoduo.com",
    "pos.baidu.com",
    "cpro.baidu.com",
    "eclick.baidu.com",
    "mobads.baidu.com",
)

# Hard allowlist (100% synced with v2ray-rules-auto Auto-v4.6)
ADBLOCK_PROTECTED_EXACT = {
    "img2.360buyimg.com",
    "mapi.m.jd.com",
    "kepler.jd.com",
    "hybrid.miniapp.taobao.com",
    "wcp.taobao.com",
    "baichuan-sdk.taobao.com",
    "baichuan-sdk.alicdn.com",
    "gvideo.qpic.cn",
    "business-api.tiktok.com",
    "ads-api.twitter.com",
    "api-adservices.apple.com",
    "static.cloudflareinsights.com",
    "collector.github.com",
    "www.googletagmanager.com",
    "googletagmanager.com",
    "www.google-analytics.com",
    "google-analytics.com",
    "app-measurement.com",
    # Verified functional endpoints present in upstream AWAvenue Only.Ads that break core app features if blocked
    "statics.woozooo.com",
    "heads-fa.spotify.com",
    "heads-ak.spotify.com.edgesuite.net",
    "video.dispatch.tc.qq.com",
    "vlive.qqvideo.tc.qq.com",
    "api5-normal-quic-lf.ixigua.com",
    "search.ixigua.com",
    "search3-search.ixigua.com",
    "search5-search-hl.ixigua.com",
    "search5-search.ixigua.com",
    "cdn.hpplay.com.cn",
    "conf.hpplay.cn",
    "gslb.hpplay.cn",
    "hpplay.cdn.cibn.cc",
    "image.hpplay.cn",
    "sdkauth.hpplay.cn",
    "sl.hpplay.cn",
    "tvapp.hpplay.cn",
    "vipauth.hpplay.cn",
    "vipgslb.hpplay.cn",
    "api.installer.xiaomi.com",
    "service.vmos.cn",
    "live-api.hktvmall.com",
    "weather-community-drcn.weather.dbankcloud.cn",
    "pay.sboot.cn",
}

ADBLOCK_PROTECTED_SUFFIXES = (
    "adjust.cn",
    "adjust.com",
)

ADBLOCK_PROTECTED_SUBSTRINGS = (
    "360buyimg",
    "miniapp.taobao",
    "baichuan-sdk",
    "wxamedia.com",
    "alipay",
    "stripe",
    "paypal",
    "shopify",
    "checkout",
    "cloudflare",
    "turnstile",
    "recaptcha",
    "hcaptcha",
    "arkoselabs",
    "funcaptcha",
    "github.com",
    "githubusercontent",
    "githubassets",
    "googletagmanager",
    "google-analytics",
    "douyinpic",
    "byteimg",
    "kwimgs",
    "hdslb",
    "bilivideo",
)

CHINA_LIST_FORCE_STRIP = {
    "google.cn",
    "g.cn",
    "1drv.ms",
    "microsoftonline.com",
    "xbox.com",
    "xboxlive.com",
    "aka.ms",
    "outlook.com",
    "hotmail.com",
    "office.com",
    "office365.com",
    "office.net",
    "sharepoint.com",
    "onenote.net",
    "msauth.net",
    "visualstudio.com",
    "windows.com",
    "windows.net",
    "oracle.com",
    "jetbrains.com",
    "amd.com",
    "ieee.org",
    "springer.com",
    "nature.com",
    "sciencedirect.com",
    "worldbank.org",
    "msecnd.net",
    "s-msedge.net",
    "akadns.net",
    "pikpak.me",
    "pikpakdrive.com",
    "sci-hub.ee",
    "picacgp.com",
    "binancezh.kim",
    "binancezh.link",
    "oklink.com",
    "hotcoin.com",
    "hoyoverse.com",
    "genshinimpact.com",
    "honkaistarrail.com",
    "honkaiimpact3.com",
    "zenlesszonezero.com",
    "yostar.net",
    "alibabacloud.com",
    "futunn.com",
    "moomoo.com",
    "tigerbrokers.com",
    "lbkrs.com",
    "byteglb.com",
    "byteoversea.net",
    "gryphline.net",
    "skport.com",
    "easebar.com",
    "rumt-us.com",
    "tebex.io",
    "ae-rus.net",
    "avail.googleflights.net",
    "firebase-settings.crashlytics.com",
    "clickserve.cc-dt.com",
    "clickserver.googleads.com",
    "dartsearch-cn.net",
    "app-analytics-services.com",
} | set(FOREIGN_AD_CORE_DOMAINS)

PROXY_SUPPLEMENT_FORCE_STRIP = {
    "edgesuite.net",
    "akadns.net",
    "amazonaws.com",
    "amazonaws.com.cn",
    "amazonaws.cn",
    "amazonaws-china.com",
    "us-west-2.amazonaws.com",
    "execute-api.us-east-1.amazonaws.com",
    "execute-api.ap-southeast-1.amazonaws.com",
    "s3-ap-southeast-1.amazonaws.com",
    "cloudfront.net",
    "cloudfront.cn",
    "cloudfront-cn.net",
    "amazon.cn",
    "z.cn",
    "paypal.com.cn",
    "shanghaidisneyresort.com",
    "csgo.com.cn",
    "dota2.com.cn",
    "sony.com.cn",
    "sonystyle.com.cn",
    "nintendoswitch.com.cn",
    "ggpht.cn",
    "kimi.com",
    "moonshot.cn",
    "minimaxi.com",
    "hailuoai.com",
}

OVERSEAS_DEDICATED_FILES = [
    "Apple.list",
    "AI.list",
    "YouTube.list",
    "Netflix.list",
    "Disney.list",
    "HBO.list",
    "Spotify.list",
    "TikTok.list",
    "Telegram.list",
    "PayPal.list",
    "Twitter.list",
    "Facebook.list",
    "Amazon.list",
    "Sony.list",
    "Nintendo.list",
    "Epic.list",
    "Steam.list",
    "GitHub.list",
]

DOMESTIC_ECOSYSTEM_FILES = [
    "BiliBili.list",
    "NetEaseMusic.list",
    "Baidu.list",
    "DouBan.list",
    "WeChat.list",
    "Sina.list",
    "Zhihu.list",
    "XiaoHongShu.list",
    "DouYin.list",
    "China.list",
    "SupplementDirect.list",
]

POST_ADBLOCK_OVERSEAS_FILES = [
    "Google.list",
    "Microsoft.list",
    "Game.list",
    "Global.list",
    "SupplementProxy.list",
]

RULESET_RE = re.compile(r"^RULE-SET,(https://[^,\s]+),([^,\s]+)(?:,.*)?$")
IP_RULE_RE = re.compile(r"^(IP-CIDR|IP-CIDR6|IP6-CIDR|IP-ASN|GEOIP),", re.I)
DOMAIN_TOKEN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
IPV4_LITERAL_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
IPV4_PREFIX_KW_RE = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.$")
DROP_RULE_TYPES = {"USER-AGENT", "URL-REGEX", "PROCESS-NAME"}
SKIP_PROXY_DROP = {"www.baidu.com", "www.163.com"}

# Overly broad DOMAIN-KEYWORD / DOMAIN-WILDCARD tokens that hijack unrelated/CN domains
BROAD_KEYWORDS_GLOBAL_DROP = {
    "porn",
    "spotify",
    "-spotify-",
    "-spotify-com",
    "tiktok",
    "telegram",
    "twitter",
    "facebook",
    "antigravity",
    "github",
    "openai",
    "paypal",
    "amazon",
    "jav",
}

BROAD_WILDCARDS_GLOBAL_DROP = {
    "apple.*",
    "iphone.*",
    "ipad.*",
    "ipod.*",
    "imac.*",
    "macbook.*",
    "macbookpro.*",
    "macbookair.*",
    "ipadair.*",
    "ipadmini.*",
    "youtube.*",
    "youtube.*.*",
    "amazonaws.*",
    "amazon.*",
    "aboutamazon*",
    "kindle.*",
    "kindleoasis.*",
    "windows-*.net",
}


def is_valid_domain_token(val: str) -> bool:
    return bool(DOMAIN_TOKEN_RE.match(val)) and not bool(IPV4_LITERAL_RE.match(val))


def fetch_text(url: str, retries: int = 3) -> str:
    last_err: Exception | None = None
    for attempt in range(1, retries + 1):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (shadowrocket-rules-auto/4.4)"})
            with urllib.request.urlopen(req, timeout=30) as resp:
                data = resp.read().decode("utf-8", errors="replace")
            head_low = data[:400].lower()
            if "<html" in head_low or "<!doctype html" in head_low or "<?xml" in head_low:
                raise RuntimeError(f"Unexpected HTML/XML error response from {url}")
            return data
        except Exception as exc:
            last_err = exc
            if attempt < retries:
                time.sleep(2 * attempt)
    raise RuntimeError(f"Failed to fetch {url}: {last_err}")


def validate_upstream_config(text: str) -> None:
    if len(text) < 4096:
        raise RuntimeError(f"Upstream config suspiciously small ({len(text)} bytes)")
    if "[General]" not in text or "[Rule]" not in text:
        raise RuntimeError("Upstream config missing required [General] or [Rule] section")


def fetch_upstream_lazy() -> tuple[str, bool]:
    UPSTREAM_CACHE_DIR.mkdir(parents=True, exist_ok=True)
    cache_path = UPSTREAM_CACHE_DIR / "lazy.conf"
    try:
        text = fetch_text(UPSTREAM_LAZY)
        validate_upstream_config(text)
        cache_path.write_text(text.replace("\r\n", "\n"), encoding="utf-8")
        print(f"[OK] Fetched upstream lazy.conf ({len(text)} bytes) & refreshed cache.")
        return text, False
    except Exception as exc:
        print(f"[WARN] Upstream lazy.conf unreachable ({exc}); checking verified cache...")
        if cache_path.is_file():
            cached = cache_path.read_text(encoding="utf-8", errors="replace")
            validate_upstream_config(cached)
            print(f"[WARN] Reusing verified local cache upstream/lazy.conf ({len(cached)} bytes).")
            return cached, True
        raise RuntimeError(f"No valid upstream or cached lazy.conf available: {exc}") from exc


def split_sections(text: str) -> list[tuple[str, list[str]]]:
    sections: list[tuple[str, list[str]]] = []
    cur_name = "__HEADER__"
    cur_lines: list[str] = []
    for raw in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        m = re.match(r"^\[([^\]]+)\]\s*$", raw)
        if m:
            sections.append((cur_name, cur_lines))
            cur_name = m.group(1).strip()
            cur_lines = []
        else:
            cur_lines.append(raw)
    sections.append((cur_name, cur_lines))
    return sections


def ensure_ip_no_resolve(line: str) -> tuple[str, bool]:
    stripped = line.strip()
    if not stripped or stripped.startswith("#") or stripped.startswith(";"):
        return line, False
    if not IP_RULE_RE.match(stripped):
        return line, False
    code_part = stripped.split("#", 1)[0].strip()
    parts = [p.strip() for p in code_part.split(",")]
    rtype = parts[0].upper()
    changed = False
    if rtype == "IP-CIDR" and len(parts) >= 2 and ":" in parts[1]:
        parts[0] = "IP-CIDR6"
        changed = True
    elif rtype == "IP6-CIDR":
        parts[0] = "IP-CIDR6"
        changed = True
    if not any(p.lower() == "no-resolve" for p in parts[2:]):
        parts.append("no-resolve")
        changed = True
    return ",".join(parts), changed


def matches_domain_set(val: str, targets: set[str] | tuple[str, ...]) -> bool:
    d = val.lower().strip(".")
    return any(d == t or d.endswith(f".{t}") for t in targets)


def sanitize_ruleset_lines(fname: str, raw_lines: list[str]) -> tuple[list[str], int, int, int]:
    """Clean upstream rulesets: fix IPv6/no-resolve, strip MITM noise, shared CDNs, broad keywords & misclassified CN business."""
    out: list[str] = []
    seen: set[str] = set()
    patched_ip = 0
    cleaned_noise = 0
    rule_count = 0

    for raw in raw_lines:
        s = raw.strip()
        if not s or s.startswith("#") or s.startswith(";"):
            continue
        code = s.split("#", 1)[0].strip()
        parts = [p.strip() for p in code.split(",")]
        if len(parts) < 2:
            continue
        rtype = parts[0].upper()
        val = parts[1].strip()
        val_low = val.lower().strip(".")
        is_cn_tld = val_low == "cn" or val_low.endswith(".cn")

        if rtype in DROP_RULE_TYPES:
            cleaned_noise += 1
            continue

        if rtype in ("DOMAIN", "DOMAIN-SUFFIX") and IPV4_LITERAL_RE.match(val_low):
            cleaned_noise += 1
            continue

        if rtype in ("DOMAIN", "DOMAIN-SUFFIX") and val_low in ("akadns.net", "edgesuite.net"):
            # Strip bare global Akamai CNAME infrastructure suffixes across ALL upstream lists
            # (exact service subdomains like apple.com.akadns.net remain intact)
            cleaned_noise += 1
            continue

        if rtype == "DOMAIN-KEYWORD":
            if val.lower() in BROAD_KEYWORDS_GLOBAL_DROP:
                cleaned_noise += 1
                continue
            m_ip = IPV4_PREFIX_KW_RE.match(val)
            if m_ip:
                octets = [int(m_ip.group(i)) for i in (1, 2, 3)]
                if all(0 <= o <= 255 for o in octets):
                    norm = f"IP-CIDR,{octets[0]}.{octets[1]}.{octets[2]}.0/24,no-resolve"
                    if norm not in seen:
                        seen.add(norm)
                        out.append(norm)
                        rule_count += 1
                    patched_ip += 1
                    continue

        if rtype == "DOMAIN-WILDCARD" and val.lower() in BROAD_WILDCARDS_GLOBAL_DROP:
            cleaned_noise += 1
            continue

        if fname == "China.list":
            if rtype == "DOMAIN-KEYWORD" and val.lower() in ("microsoft", "aliyun", "alicdn", "officecdn", ".tmall.com"):
                cleaned_noise += 1
                continue
            if rtype == "DOMAIN-WILDCARD" and val.lower() == "windows-*.net":
                cleaned_noise += 1
                continue
            if rtype in ("DOMAIN", "DOMAIN-SUFFIX") and matches_domain_set(val, CHINA_LIST_FORCE_STRIP):
                cleaned_noise += 1
                continue
        elif fname == "SteamCN.list":
            # Align Steam CM/Workshop with Windows (proxy), keep big Steam game downloads (steamcontent/dl.*) direct
            if rtype in ("DOMAIN", "DOMAIN-SUFFIX") and val_low in (
                "steamusercontent.com",
                "steamserver.net",
                "cm.steampowered.com",
            ):
                cleaned_noise += 1
                continue
        elif fname == "Steam.list":
            # Strip Perfect World China CSGO/Dota2/SteamCN and domestic Quantil/Qiniu Steam China CDN relays
            if rtype in ("DOMAIN", "DOMAIN-SUFFIX") and (
                val_low in (
                    "csgo.com.cn",
                    "dota2.com.cn",
                    "csgo.wmsj.cn",
                    "dota2.wmsj.cn",
                    "wmsjsteam.com",
                    "steam.apac.qtlglb.com",
                    "steam.eca.qtlglb.com",
                    "steam.naeu.qtlglb.com",
                    "steam.ru.qtlglb.com",
                    "lv.queniujq.cn",
                    "client-update.queniuqe.com",
                )
            ):
                cleaned_noise += 1
                continue
        elif fname == "Game.list":
            if rtype in ("DOMAIN", "DOMAIN-SUFFIX") and val_low in (
                "csgo.com.cn",
                "dota2.com.cn",
                "cn-playnow.com.cn",
                "pokemon-unitepgame.com",
                "lv.queniujq.cn",
                "client-update.queniuqe.com",
            ):
                cleaned_noise += 1
                continue
        elif fname == "GitHub.list":
            if rtype == "DOMAIN-KEYWORD" and val.lower() == "github":
                cleaned_noise += 1
                continue
            if rtype in ("DOMAIN", "DOMAIN-SUFFIX") and val_low == "github-avatars.oss-cn-hongkong.aliyuncs.com":
                cleaned_noise += 1
                continue
        elif fname == "AI.list":
            if rtype == "DOMAIN-KEYWORD" and val.lower() == "openai":
                cleaned_noise += 1
                continue
            if rtype == "IP-ASN" and val == "20473":
                # Strip entire Vultr cloud ASN (20473) to prevent hijacking unrelated Vultr-hosted services
                cleaned_noise += 1
                continue
            if rtype in ("DOMAIN", "DOMAIN-SUFFIX") and val_low in (
                "challenges.cloudflare.com",
                "kimi.com",
                "moonshot.cn",
                "minimaxi.com",
                "hailuoai.com",
            ):
                cleaned_noise += 1
                continue
        elif fname == "PayPal.list":
            if rtype == "DOMAIN-KEYWORD" and val.lower() == "paypal":
                cleaned_noise += 1
                continue
            if rtype in ("DOMAIN", "DOMAIN-SUFFIX") and is_cn_tld:
                cleaned_noise += 1
                continue
        elif fname == "Sony.list":
            if rtype in ("DOMAIN", "DOMAIN-SUFFIX") and is_cn_tld:
                cleaned_noise += 1
                continue
        elif fname == "Nintendo.list":
            if rtype in ("DOMAIN", "DOMAIN-SUFFIX") and (
                is_cn_tld or val_low in ("pokemon-unitepgame.com",)
            ):
                cleaned_noise += 1
                continue
        elif fname == "YouTube.list":
            if rtype in ("DOMAIN", "DOMAIN-SUFFIX") and val_low == "ggpht.cn":
                cleaned_noise += 1
                continue
        elif fname == "TikTok.list":
            if rtype in ("DOMAIN", "DOMAIN-SUFFIX") and matches_domain_set(
                val,
                ("snssdk.com", "ibytedtos.com", "bytedapm.com", "marscode.com", "trae.ai", "trae-api-sg.mchost.guru"),
            ):
                cleaned_noise += 1
                continue
        elif fname == "Netflix.list":
            # Strip bulk public-cloud (AWS/GCP/Akamai) IP-CIDRs while keeping Netflix domains & Netflix ASN
            if rtype in ("IP-CIDR", "IP-CIDR6", "IP6-CIDR"):
                cleaned_noise += 1
                continue
            if rtype in ("DOMAIN", "DOMAIN-SUFFIX") and val_low in (
                "us-west-2.amazonaws.com",
                "onetrust.com",
                "cookielaw.org",
            ):
                cleaned_noise += 1
                continue
        elif fname == "Disney.list":
            if rtype in ("DOMAIN", "DOMAIN-SUFFIX") and val_low in (
                "execute-api.us-east-1.amazonaws.com",
                "shanghaidisneyresort.com",
            ):
                cleaned_noise += 1
                continue
        elif fname == "HBO.list":
            if rtype in ("DOMAIN", "DOMAIN-SUFFIX") and val_low in (
                "execute-api.us-east-1.amazonaws.com",
                "execute-api.ap-southeast-1.amazonaws.com",
                "s3-ap-southeast-1.amazonaws.com",
            ):
                cleaned_noise += 1
                continue
        elif fname == "Microsoft.list":
            if rtype in ("DOMAIN", "DOMAIN-SUFFIX") and val_low == "edgesuite.net":
                cleaned_noise += 1
                continue
        elif fname == "Apple.list":
            # Keep ALL Apple .cn domains (apple.com.cn, icloud.com.cn, apple.cn) PROXY;
            # strip non-Apple infra AND bare global Akamai suffix akadns.net (exact Apple *.akadns.net stays intact)
            if rtype in ("DOMAIN", "DOMAIN-SUFFIX") and val_low in (
                "akadns.net",
                "digicert.com",
                "digicert.cn",
                "crashlytics.com",
                "dispatcher.is.autonavi.com",
            ):
                cleaned_noise += 1
                continue
        elif fname == "Amazon.list":
            # Strip blanket public clouds, wildcards, and domestic China Amazon/AWS-CN (.cn + amzndns-cn.*)
            if rtype in ("DOMAIN", "DOMAIN-SUFFIX") and (
                is_cn_tld
                or val_low in (
                    "amazonaws.com",
                    "amazonaws-china.com",
                    "cloudfront.net",
                    "cloudfront-cn.net",
                    "amzndns-cn.biz",
                    "amzndns-cn.com",
                    "amzndns-cn.net",
                )
            ):
                cleaned_noise += 1
                continue
            if rtype == "DOMAIN-WILDCARD" and val.lower() in (
                "amazonaws.*",
                "amazon.*",
                "aboutamazon*",
                "kindle.*",
                "kindleoasis.*",
            ):
                cleaned_noise += 1
                continue
        elif fname == "Global.list":
            if rtype == "DOMAIN-KEYWORD" and val.lower() in ("jav", "amazon", "paypal", "github", "openai"):
                cleaned_noise += 1
                continue
            if rtype in ("DOMAIN", "DOMAIN-SUFFIX") and val_low in (
                "edgesuite.net",
                "us-west-2.amazonaws.com",
                "execute-api.us-east-1.amazonaws.com",
                "execute-api.ap-southeast-1.amazonaws.com",
                "s3-ap-southeast-1.amazonaws.com",
                "client-update.queniuqe.com",
                "lv.queniujq.cn",
                "asfiovnxocqpcry.com.cn",
            ):
                cleaned_noise += 1
                continue

        fixed, changed = ensure_ip_no_resolve(code)
        if changed:
            patched_ip += 1
        if fixed not in seen:
            seen.add(fixed)
            out.append(fixed)
            rule_count += 1

    return out, rule_count, patched_ip, cleaned_noise


def _count_active_rules(path: Path) -> int:
    return sum(
        1
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines()
        if line.strip() and not line.strip().startswith("#") and not line.strip().startswith(";")
    )


def mirror_rulesets(lazy_text: str) -> tuple[dict[str, str], dict[str, dict]]:
    MIRRORS_DIR.mkdir(parents=True, exist_ok=True)
    url_to_name: dict[str, str] = {}
    stats: dict[str, dict] = {}

    ordered_urls: list[str] = []
    seen_urls: set[str] = set()
    for raw in lazy_text.splitlines():
        m = RULESET_RE.match(raw.strip())
        if not m:
            continue
        url = m.group(1)
        if url not in seen_urls:
            seen_urls.add(url)
            ordered_urls.append(url)

    if len(ordered_urls) < 10:
        raise RuntimeError(f"Too few upstream RULE-SET entries parsed from lazy.conf: {len(ordered_urls)}")

    used_names: set[str] = set()
    fallback_reused = 0
    for url in ordered_urls:
        fname = url.rsplit("/", 1)[-1]
        if not fname.endswith(".list"):
            fname = f"{fname}.list"
        if fname in used_names:
            stem = fname[:-5]
            h = hashlib.sha256(url.encode("utf-8")).hexdigest()[:6]
            fname = f"{stem}_{h}.list"
        used_names.add(fname)

        target_path = MIRRORS_DIR / fname
        try:
            content = fetch_text(url)
            raw_lines = content.replace("\r\n", "\n").replace("\r", "\n").splitlines()
            cleaned, rule_count, patched_ip, cleaned_noise = sanitize_ruleset_lines(fname, raw_lines)
            if rule_count < 2:
                raise RuntimeError(f"Mirrored ruleset {fname} from {url} has too few rules ({rule_count})")
            header = [
                f"# Mirrored & sanitized cache from {url}",
                f"# rules={rule_count}, ip_normalized={patched_ip}, noise_stripped={cleaned_noise}",
            ]
            target_path.write_text("\n".join(header + cleaned) + "\n", encoding="utf-8")
            url_to_name[url] = fname
            stats[fname] = {
                "upstream": url,
                "rules": rule_count,
                "patched_no_resolve": patched_ip,
                "noise_stripped": cleaned_noise,
            }
        except Exception as exc:
            if target_path.is_file():
                existing_count = _count_active_rules(target_path)
                if existing_count >= 2:
                    fallback_reused += 1
                    print(f"[WARN] Upstream {fname} failed ({exc}); keeping verified cache ({existing_count} rules).")
                    url_to_name[url] = fname
                    stats[fname] = {
                        "upstream": url,
                        "rules": existing_count,
                        "patched_no_resolve": 0,
                        "noise_stripped": 0,
                        "reused_local_mirror": True,
                    }
                    continue
            raise

    if fallback_reused:
        print(f"[WARN] Total rulesets served from verified cache due to upstream errors: {fallback_reused}")
    return url_to_name, stats


def collect_covered_domains(rule_files: list[Path]) -> tuple[set[str], set[str]]:
    exact: set[str] = set()
    suffix: set[str] = set()
    for path in rule_files:
        if not path.is_file():
            continue
        for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
            s = raw.strip()
            if not s or s.startswith("#") or s.startswith(";"):
                continue
            parts = [p.strip() for p in s.split(",")]
            if len(parts) < 2:
                continue
            rtype, val = parts[0].upper(), parts[1].lower()
            if rtype == "DOMAIN":
                exact.add(val)
            elif rtype == "DOMAIN-SUFFIX":
                suffix.add(val)
    return exact, suffix


def is_covered(domain: str, exact: set[str], suffix: set[str]) -> bool:
    d = domain.lower().strip(".")
    if d in exact or d in suffix:
        return True
    parts = d.split(".")
    for i in range(1, len(parts) - 1):
        if ".".join(parts[i:]) in suffix:
            return True
    if len(parts) >= 2 and parts[-1] in suffix:
        return True
    return False


def _is_covered_by_strict_parent(domain: str, suffix_set: set[str]) -> bool:
    parts = domain.lower().strip(".").split(".")
    for i in range(1, len(parts)):
        if ".".join(parts[i:]) in suffix_set:
            return True
    return False


def parse_clash_domain_list(text: str) -> set[str]:
    out: set[str] = set()
    for raw in text.splitlines():
        s = raw.strip()
        if not s or s.startswith("#") or s.startswith(";"):
            continue
        parts = [p.strip() for p in s.split(",")]
        if len(parts) >= 2 and parts[0].upper() in ("DOMAIN", "DOMAIN-SUFFIX"):
            d = parts[1].lower().strip(".")
            if is_valid_domain_token(d):
                out.add(d)
    return out


def parse_gfwlist(b64_text: str) -> set[str]:
    decoded = base64.b64decode(b64_text).decode("utf-8", errors="replace")
    out: set[str] = set()
    for raw in decoded.splitlines():
        s = raw.strip()
        if not s or s.startswith("!") or s.startswith("[") or s.startswith("@@") or s.startswith("/"):
            continue
        s = re.sub(r"^\|{1,2}", "", s)
        s = re.sub(r"^https?://", "", s)
        s = s.lstrip(".")
        host = s.split("/", 1)[0].split(":", 1)[0].lower().strip(".")
        if "*" in host or not is_valid_domain_token(host):
            continue
        out.add(host)
    return out


def parse_v2fly_file(
    v2fly_dir: Path,
    name: str,
    seen: set[tuple[str, bool, str | None]] | None = None,
    *,
    exclude_not_cn: bool = False,
    require_attr: str | None = None,
) -> set[str]:
    """Recursively parse v2fly domain-list-community file while preserving @!cn exclusion and @attr filters."""
    if seen is None:
        seen = set()
    if name in ("cn", "geolocation-cn"):
        exclude_not_cn = True
    state_key = (name, exclude_not_cn, require_attr)
    if state_key in seen:
        return set()
    seen.add(state_key)
    fpath = v2fly_dir / name
    if not fpath.is_file():
        return set()
    out: set[str] = set()
    for raw in fpath.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        tokens = line.split()
        head = tokens[0]
        attrs = set(tokens[1:])
        if head.startswith("include:"):
            inc_spec = head.split(":", 1)[1].strip()
            inc_attr = require_attr
            if "@" in inc_spec:
                inc_name, attr_suffix = inc_spec.split("@", 1)
                inc_attr = f"@{attr_suffix}"
            else:
                inc_name = inc_spec
            for a in attrs:
                if a.startswith("@"):
                    inc_attr = a
            out.update(
                parse_v2fly_file(
                    v2fly_dir,
                    inc_name,
                    seen,
                    exclude_not_cn=exclude_not_cn,
                    require_attr=inc_attr,
                )
            )
            continue
        if exclude_not_cn and "@!cn" in attrs:
            continue
        if require_attr and require_attr not in attrs:
            continue
        if head.startswith("regexp:") or head.startswith("keyword:"):
            continue
        val = head.split(":", 1)[1] if ":" in head else head
        val = val.lower().strip(".")
        if is_valid_domain_token(val):
            out.add(val)
    return out


def collapse_subdomains(domains: set[str]) -> list[str]:
    kept: set[str] = set()
    for d in sorted(domains, key=lambda x: (x.count("."), x)):
        parts = d.split(".")
        if not any(".".join(parts[i:]) in kept for i in range(1, len(parts) - 1)):
            kept.add(d)
    return sorted(kept)


def build_microsoft_cn() -> tuple[list[str], bool]:
    """Build MicrosoftCN exact domains from Sukka microsoft_cdn with verified cache fallback."""
    domains: set[str] = set(MICROSOFT_CN_CORE_DOMAINS)
    UPSTREAM_CACHE_DIR.mkdir(parents=True, exist_ok=True)
    used_fallback = False
    try:
        sukka_txt = fetch_text(SUKKA_MICROSOFT_CDN)
        parsed = parse_clash_domain_list(sukka_txt)
        if len(parsed) < SUKKA_MS_HARD_MIN:
            raise RuntimeError(f"Sukka microsoft_cdn suspiciously small ({len(parsed)} entries)")
        SUKKA_MS_CACHE_PATH.write_text(sukka_txt.replace("\r\n", "\n"), encoding="utf-8")
        domains |= parsed
    except Exception as exc:
        used_fallback = True
        print(f"[WARN] Sukka microsoft_cdn unavailable ({exc}); checking verified local cache...")
        if SUKKA_MS_CACHE_PATH.is_file():
            cached = parse_clash_domain_list(SUKKA_MS_CACHE_PATH.read_text(encoding="utf-8", errors="replace"))
            if len(cached) >= SUKKA_MS_HARD_MIN:
                domains |= cached
                print(f"[WARN] Reused verified local cache {SUKKA_MS_CACHE_PATH.name} ({len(cached)} entries).")

    # Never include broad shared Microsoft infra suffixes
    domains.discard("msecnd.net")
    domains.discard("s-msedge.net")

    final_domains = collapse_subdomains(domains)
    lines = [f"DOMAIN-SUFFIX,{d}" for d in final_domains]
    (MIRRORS_DIR / "MicrosoftCN.list").write_text(
        "\n".join(["# MicrosoftCN.list (DIRECT)", f"# Total: {len(lines)}"] + lines) + "\n",
        encoding="utf-8",
    )
    return lines, used_fallback


def _fetch_cached_supplement(url: str, cache_name: str, parser, min_items: int) -> tuple[set[str], bool]:
    """Fetch a supplement upstream source with per-source local cache fallback (eliminates silent rule loss)."""
    SUPPLEMENTS_CACHE_DIR.mkdir(parents=True, exist_ok=True)
    cache_path = SUPPLEMENTS_CACHE_DIR / cache_name
    try:
        txt = fetch_text(url)
        parsed = parser(txt)
        if len(parsed) < min_items:
            raise RuntimeError(f"{cache_name} returned suspiciously few entries ({len(parsed)} < {min_items})")
        cache_path.write_text(txt.replace("\r\n", "\n"), encoding="utf-8")
        return parsed, False
    except Exception as exc:
        print(f"[WARN] Supplement source {cache_name} unavailable ({exc}); checking verified cache...")
        if cache_path.is_file():
            cached_parsed = parser(cache_path.read_text(encoding="utf-8", errors="replace"))
            if len(cached_parsed) >= min_items:
                print(f"[WARN] Reused verified supplement cache {cache_name} ({len(cached_parsed)} entries).")
                return cached_parsed, True
        raise RuntimeError(f"Supplement source {cache_name} failed with no valid cache available: {exc}") from exc


def build_supplements(v2fly_dir: Path, mirrored_files: list[Path]) -> tuple[int, int, dict[str, dict]]:
    """Compile daily direct & proxy supplements with per-source cache fallback (zero silent drops)."""
    exact_cov, suffix_cov = collect_covered_domains(mirrored_files)

    supp_fallbacks: dict[str, dict] = {}
    sources_spec = [
        ("acl4ssr-china.list", ACL4SSR_CHINA_DOMAIN, parse_clash_domain_list, 500),
        ("acl4ssr-proxy-lite.list", ACL4SSR_PROXY_LITE, parse_clash_domain_list, 100),
        ("acl4ssr-gfw.list", ACL4SSR_GFW, parse_clash_domain_list, 500),
        ("gfwlist.txt", GFWLIST_URL, parse_gfwlist, 500),
    ]
    loaded: dict[str, set[str]] = {}
    for cache_name, url, parser, min_items in sources_spec:
        items, used_fb = _fetch_cached_supplement(url, cache_name, parser, min_items)
        loaded[cache_name] = items
        if used_fb:
            supp_fallbacks[cache_name] = {"reused_cache": True, "count": len(items)}

    acl_cn = loaded["acl4ssr-china.list"]
    proxy_candidates = loaded["acl4ssr-proxy-lite.list"] | loaded["acl4ssr-gfw.list"] | loaded["gfwlist.txt"]

    direct_candidates = set(acl_cn)
    if v2fly_dir.is_dir():
        v2_cn = parse_v2fly_file(v2fly_dir, "cn")
        direct_candidates |= {d for d in v2_cn if d.count(".") <= 2}

    proxy_suffix_set = set(proxy_candidates)
    safe_direct: set[str] = set()
    for d in direct_candidates:
        if matches_domain_set(d, CHINA_LIST_FORCE_STRIP):
            continue
        if is_covered(d, exact_cov, suffix_cov):
            continue
        if is_covered(d, proxy_candidates, proxy_suffix_set):
            continue
        safe_direct.add(d)

    domestic_only_files = [
        MIRRORS_DIR / fn
        for fn in DOMESTIC_ECOSYSTEM_FILES
        if fn != "SupplementDirect.list" and (MIRRORS_DIR / fn).is_file()
    ]
    cn_exact_cov, cn_suffix_cov = collect_covered_domains(domestic_only_files)
    for cdn in DOMESTIC_CDN_GUARD_DOMAINS:
        if not is_covered(cdn, cn_exact_cov, cn_suffix_cov):
            safe_direct.add(cdn)

    safe_proxy: set[str] = set()
    for d in proxy_candidates:
        if d in PROXY_SUPPLEMENT_FORCE_STRIP:
            continue
        if is_covered(d, exact_cov, suffix_cov):
            continue
        if d in DOMESTIC_CDN_GUARD_DOMAINS:
            continue
        safe_proxy.add(d)

    direct_final = collapse_subdomains(safe_direct)
    proxy_final = collapse_subdomains(safe_proxy)

    (MIRRORS_DIR / "SupplementDirect.list").write_text(
        "\n".join(["# SupplementDirect.list", f"# Total: {len(direct_final)}"] + [f"DOMAIN-SUFFIX,{d}" for d in direct_final]) + "\n",
        encoding="utf-8",
    )
    (MIRRORS_DIR / "SupplementProxy.list").write_text(
        "\n".join(["# SupplementProxy.list", f"# Total: {len(proxy_final)}"] + [f"DOMAIN-SUFFIX,{d}" for d in proxy_final]) + "\n",
        encoding="utf-8",
    )
    return len(direct_final), len(proxy_final), supp_fallbacks


def parse_adblock_ruleset_text(text: str) -> tuple[set[str], set[str]]:
    exact: set[str] = set()
    suffix: set[str] = set()
    for raw in text.replace("\r\n", "\n").splitlines():
        s = raw.strip()
        if not s or s.startswith("#") or s.startswith(";"):
            continue
        code = s.split("#", 1)[0].strip()
        parts = [p.strip() for p in code.split(",")]
        if len(parts) < 2:
            continue
        rtype = parts[0].upper()
        val = parts[1].lower().strip(".")
        if not is_valid_domain_token(val):
            continue
        if rtype == "DOMAIN":
            exact.add(val)
        elif rtype == "DOMAIN-SUFFIX":
            suffix.add(val)
    return exact, suffix


def is_protected_from_adblock(domain: str) -> bool:
    d = domain.lower().strip(".")
    if d in ADBLOCK_PROTECTED_EXACT:
        return True
    if any(d == s or d.endswith("." + s) for s in ADBLOCK_PROTECTED_SUFFIXES):
        return True
    return any(sub in d for sub in ADBLOCK_PROTECTED_SUBSTRINGS)


def build_strict_adblock_rules(
    custom_rules: list[str],
    prev_ad_count: int = 0,
) -> tuple[list[str], int, bool]:
    """Compile surgical domestic + foreign pure-ad rules with local cache fallback & shrinkage guards."""
    override_exact: set[str] = set()
    override_suffix: set[str] = set()
    for line in custom_rules:
        parts = [p.strip() for p in line.split(",")]
        if len(parts) >= 3 and parts[2].upper() in ("DIRECT", "PROXY"):
            rt = parts[0].upper()
            dom = parts[1].lower().strip(".")
            if rt == "DOMAIN":
                override_exact.add(dom)
            elif rt == "DOMAIN-SUFFIX":
                override_suffix.add(dom)

    def _is_custom_overridden(d: str) -> bool:
        return d in override_exact or is_covered(d, set(), override_suffix)

    raw_exact: set[str] = set(STRICT_CN_AD_FALLBACK_EXACT)
    raw_suffix: set[str] = set(FOREIGN_AD_CORE_DOMAINS)

    UPSTREAM_CACHE_DIR.mkdir(parents=True, exist_ok=True)
    used_fallback = False
    loaded = False
    try:
        txt = fetch_text(AWAVENUE_ONLY_ADS_RULESET)
        ex, sf = parse_adblock_ruleset_text(txt)
        if len(ex) + len(sf) < ADBLOCK_HARD_MIN:
            raise RuntimeError(f"Upstream AWAvenue Only.Ads suspiciously small ({len(ex) + len(sf)} entries)")
        AWAVENUE_CACHE_PATH.write_text(txt.replace("\r\n", "\n"), encoding="utf-8")
        raw_exact |= ex
        raw_suffix |= sf
        loaded = True
    except Exception as exc:
        used_fallback = True
        print(f"[WARN] AWAvenue-Only.Ads unavailable ({exc}); checking verified cache...")
        if AWAVENUE_CACHE_PATH.is_file():
            cached_txt = AWAVENUE_CACHE_PATH.read_text(encoding="utf-8", errors="replace")
            ex, sf = parse_adblock_ruleset_text(cached_txt)
            if len(ex) + len(sf) >= ADBLOCK_HARD_MIN:
                raw_exact |= ex
                raw_suffix |= sf
                loaded = True
                print(f"[WARN] Reused verified cache {AWAVENUE_CACHE_PATH.name} ({len(ex) + len(sf)} entries).")

    if not loaded:
        print("[WARN] Neither upstream nor cached AWAvenue Only.Ads available; checking hard floor...")

    kept_suffix_raw: set[str] = set()
    kept_exact_raw: set[str] = set()
    protected_dropped = 0

    for d in raw_suffix:
        if _is_custom_overridden(d):
            continue
        if is_protected_from_adblock(d):
            protected_dropped += 1
            continue
        kept_suffix_raw.add(d)

    collapsed_suffix = collapse_subdomains(kept_suffix_raw)
    collapsed_suffix_set = set(collapsed_suffix)

    for d in raw_exact:
        if _is_custom_overridden(d):
            continue
        if is_protected_from_adblock(d):
            protected_dropped += 1
            continue
        if is_covered(d, set(), collapsed_suffix_set):
            continue
        kept_exact_raw.add(d)

    final_rules = (
        [f"DOMAIN-SUFFIX,{d}" for d in collapsed_suffix]
        + [f"DOMAIN,{d}" for d in sorted(kept_exact_raw)]
    )

    if len(final_rules) < ADBLOCK_HARD_MIN:
        raise RuntimeError(
            f"Reject.list rule count {len(final_rules)} fell below hard minimum {ADBLOCK_HARD_MIN}; aborting!"
        )
    if prev_ad_count >= ADBLOCK_HARD_MIN:
        shrink_pct = (prev_ad_count - len(final_rules)) / prev_ad_count * 100.0
        if shrink_pct > ADBLOCK_MAX_SHRINK_PCT:
            raise RuntimeError(
                f"Reject.list shrank abnormally: {prev_ad_count} -> {len(final_rules)} "
                f"(-{shrink_pct:.1f}% > {ADBLOCK_MAX_SHRINK_PCT}%); aborting!"
            )

    return final_rules, protected_dropped, used_fallback


def _merge_lite_ruleset(
    *,
    source_files: list[Path],
    inline_rules: list[str],
    earlier_exact: set[str],
    earlier_suffix: set[str],
    earlier_other: set[str],
) -> tuple[list[str], set[str], set[str], set[str]]:
    raw_entries: list[str] = []
    for fpath in source_files:
        if not fpath.is_file():
            continue
        for ln in fpath.read_text(encoding="utf-8", errors="replace").splitlines():
            s = ln.strip()
            if not s or s.startswith("#") or s.startswith(";"):
                continue
            raw_entries.append(s.split("#", 1)[0].strip())
    for ln in inline_rules:
        s = ln.strip()
        if s and not s.startswith("#") and not s.startswith(";"):
            raw_entries.append(s)

    own_suffix_raw: set[str] = set()
    parsed_entries: list[tuple[str, str, str]] = []
    for entry in raw_entries:
        fixed, _ = ensure_ip_no_resolve(entry)
        parts = [p.strip() for p in fixed.split(",")]
        if len(parts) < 2:
            continue
        rtype = parts[0].upper()
        val = parts[1].strip()
        if IP_RULE_RE.match(fixed) and len(parts) >= 3 and parts[2].upper() in ("DIRECT", "PROXY", "REJECT"):
            parts = [parts[0], parts[1]] + [p for p in parts[3:] if p]
            if not any(p.lower() == "no-resolve" for p in parts[2:]):
                parts.append("no-resolve")
            fixed = ",".join(parts)
        parsed_entries.append((rtype, val.lower().strip("."), fixed))
        if rtype == "DOMAIN-SUFFIX":
            own_suffix_raw.add(val.lower().strip("."))

    combined_suffix = earlier_suffix | own_suffix_raw
    out: list[str] = []
    seen_lines: set[str] = set()
    kept_exact: set[str] = set()
    kept_suffix: set[str] = set()
    kept_other: set[str] = set()

    for rtype, val_low, fixed in parsed_entries:
        if rtype == "DOMAIN-SUFFIX":
            if IPV4_LITERAL_RE.match(val_low):
                continue
            if val_low in earlier_suffix or _is_covered_by_strict_parent(val_low, combined_suffix):
                continue
            norm = f"DOMAIN-SUFFIX,{val_low}"
            if norm not in seen_lines:
                seen_lines.add(norm)
                out.append(norm)
                kept_suffix.add(val_low)
        elif rtype == "DOMAIN":
            if IPV4_LITERAL_RE.match(val_low):
                continue
            if val_low in earlier_exact or is_covered(val_low, set(), combined_suffix):
                continue
            norm = f"DOMAIN,{val_low}"
            if norm not in seen_lines:
                seen_lines.add(norm)
                out.append(norm)
                kept_exact.add(val_low)
        else:
            key_low = fixed.lower()
            if key_low in earlier_other or key_low in seen_lines:
                continue
            seen_lines.add(key_low)
            kept_other.add(key_low)
            out.append(fixed)

    return out, kept_exact, kept_suffix, kept_other


def build_lite_rulesets(
    ad_rules: list[str],
    extra_direct: list[str],
    extra_proxy: list[str],
) -> dict[str, int]:
    LITE_RULES_DIR.mkdir(parents=True, exist_ok=True)
    counts: dict[str, int] = {}

    def _existing(names: list[str]) -> list[Path]:
        paths: list[Path] = []
        for fn in names:
            p = (RULES_DIR / fn) if fn == "AppleOverseas.list" else (MIRRORS_DIR / fn)
            if p.is_file():
                paths.append(p)
        return paths

    dp_lines, dp_ex, dp_sf, dp_oth = _merge_lite_ruleset(
        source_files=_existing(["Lan.list", "SteamCN.list", "MicrosoftCN.list"]),
        inline_rules=list(PRIVATE_IP_RULESET_LINES),
        earlier_exact=set(),
        earlier_suffix=set(),
        earlier_other=set(),
    )
    (LITE_RULES_DIR / "DirectPriority.list").write_text(
        "\n".join([
            "# rules/lite/DirectPriority.list — Unified Lite Layer 1 (DIRECT)",
            "# Contains: Lan + Private/CGNAT IP-CIDR + iOS captive/time + SteamCN/PlayStationCN + MicrosoftCN Exact Office/Update CDN",
            f"# Total rules: {len(dp_lines)}",
        ] + dp_lines) + "\n",
        encoding="utf-8",
    )
    counts["DirectPriority"] = len(dp_lines)

    (LITE_RULES_DIR / "Reject.list").write_text(
        "\n".join([
            "# rules/lite/Reject.list — Unified Lite Layer 2 (REJECT)",
            "# Contains: AWAvenue Only.Ads + Core Pure Foreign Ads (0 checkout/payment/deep-link/core-app disruption)",
            f"# Total rules: {len(ad_rules)}",
        ] + ad_rules) + "\n",
        encoding="utf-8",
    )
    counts["Reject"] = len(ad_rules)

    pp_lines, pp_ex, pp_sf, pp_oth = _merge_lite_ruleset(
        source_files=_existing(["AppleOverseas.list"] + OVERSEAS_DEDICATED_FILES),
        inline_rules=list(OVERSEAS_PRIORITY_INLINE_RULES),
        earlier_exact=dp_ex,
        earlier_suffix=dp_sf,
        earlier_other=dp_oth,
    )
    (LITE_RULES_DIR / "ProxyPriority.list").write_text(
        "\n".join([
            "# rules/lite/ProxyPriority.list — Unified Lite Layer 3 (PROXY)",
            "# Contains: Apple All-Proxy + CapCut/TikTok + Overseas & Intl AI + Blocked/Intl Services + GitHub/Streaming/Steam CM",
            f"# Total rules: {len(pp_lines)}",
        ] + pp_lines) + "\n",
        encoding="utf-8",
    )
    counts["ProxyPriority"] = len(pp_lines)

    cn_lines, cn_ex, cn_sf, cn_oth = _merge_lite_ruleset(
        source_files=_existing(DOMESTIC_ECOSYSTEM_FILES + extra_direct),
        inline_rules=[],
        earlier_exact=dp_ex | pp_ex,
        earlier_suffix=dp_sf | pp_sf,
        earlier_other=dp_oth | pp_oth,
    )
    (LITE_RULES_DIR / "China.list").write_text(
        "\n".join([
            "# rules/lite/China.list — Unified Lite Layer 4 (DIRECT)",
            "# Contains: Domestic ecosystem + CN AI portals + CN CDN guard + SupplementDirect",
            f"# Total rules: {len(cn_lines)}",
        ] + cn_lines) + "\n",
        encoding="utf-8",
    )
    counts["China"] = len(cn_lines)

    gl_lines, _, _, _ = _merge_lite_ruleset(
        source_files=_existing(POST_ADBLOCK_OVERSEAS_FILES + extra_proxy),
        inline_rules=[],
        earlier_exact=dp_ex | pp_ex | cn_ex,
        earlier_suffix=dp_sf | pp_sf | cn_sf,
        earlier_other=dp_oth | pp_oth | cn_oth,
    )
    (LITE_RULES_DIR / "Global.list").write_text(
        "\n".join([
            "# rules/lite/Global.list — Unified Lite Layer 5 (PROXY)",
            "# Contains: Google + Microsoft + Game + Global + SupplementProxy (fully deduplicated complement)",
            f"# Total rules: {len(gl_lines)}",
        ] + gl_lines) + "\n",
        encoding="utf-8",
    )
    counts["Global"] = len(gl_lines)
    return counts


def load_custom_rules() -> list[str]:
    path = ROOT / "custom-rules.txt"
    if not path.is_file():
        return []
    out: list[str] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        s = raw.split("#", 1)[0].strip()
        if not s:
            continue
        fixed, _ = ensure_ip_no_resolve(s)
        out.append(fixed)
    return out


def patch_general_section(lines: list[str]) -> list[str]:
    out: list[str] = []
    seen_keys: set[str] = set()
    overrides = {
        "dns-server": PROXY_DOH,
        "direct-dns-server": CN_DOH,
        "proxy-dns-server": CN_DOH,
        "fallback-dns-server": PROXY_FALLBACK_DOH,
        "dns-fallback-system": "false",
        "dns-direct-system": "false",
        "allow-dns-svcb": "false",
        "hijack-dns": "8.8.8.8:53,8.8.4.4:53,1.1.1.1:53,1.0.0.1:53",
        "block-quic": "all-proxy",
        "ipv6": "false",
        "prefer-ipv6": "false",
    }
    drop_keys = {"allow-dns-all"}
    for raw in lines:
        s = raw.strip()
        if not s or s.startswith("#") or s.startswith(";"):
            out.append(raw)
            continue
        if "=" in s:
            k, v = s.split("=", 1)
            key = k.strip().lower()
            val = v.strip()
            if key in drop_keys:
                continue
            if key == "skip-proxy":
                items = [it.strip() for it in val.split(",") if it.strip() and it.strip().lower() not in SKIP_PROXY_DROP]
                for add_it in ("100.64.0.0/10", *LAN_SYSTEM_DNS_HOSTS):
                    if add_it not in items:
                        items.append(add_it)
                out.append(f"{k.strip()} = {','.join(items)}")
                seen_keys.add(key)
                continue
            if key == "tun-excluded-routes":
                if "100.64.0.0/10" not in val:
                    val = f"{val},100.64.0.0/10"
                out.append(f"{k.strip()} = {val}")
                seen_keys.add(key)
                continue
            if key in overrides:
                out.append(f"{k.strip()} = {overrides[key]}")
                seen_keys.add(key)
                continue
        out.append(raw)

    missing = [k for k in overrides if k not in seen_keys]
    if missing:
        out.append("")
        out.append("# [Auto v4.5 DNS Leak-Prevention & Pure-IP DoH Patch]")
        for k in missing:
            out.append(f"{k} = {overrides[k]}")
    return out


def patch_host_section(lines: list[str]) -> list[str]:
    out: list[str] = []
    for raw in lines:
        low = raw.strip().lower()
        if low.startswith("*.apple.com") or low.startswith("*.icloud.com"):
            continue
        out.append(raw)
    existing_keys = {
        raw.split("=", 1)[0].strip().lower()
        for raw in out
        if "=" in raw and not raw.strip().startswith(("#", ";"))
    }
    for host in LAN_SYSTEM_DNS_HOSTS:
        if host.lower() not in existing_keys:
            out.append(f"{host} = server:system")
            existing_keys.add(host.lower())
    if "localhost" not in existing_keys:
        out.append("localhost = 127.0.0.1")
    return out


def build_unified_config(upstream_text: str, custom_rules: list[str]) -> str:
    sections = split_sections(upstream_text)
    header = [
        "# ============================================================",
        "# shadowrocket-rules-auto (v4.5 Unified) — 唯一极简五表智能分流（国内外精准去广告）",
        "# Generated automatically by GitHub Actions (Do NOT edit manually)",
        "# Architecture: 5 merged Lite tables, 0 policy groups, 0 background speed-test",
        "# Policy: LAN/SteamCN/PlayStationCN/MicrosoftCN-Exact/CN + GEOIP,CN -> DIRECT | Overseas + Apple + Unknown -> PROXY",
        "# DNS: Ali/Tencent UDP+DoH for CN/nodes, pure-IP #proxy DoH for remote/fallback, system DNS for LAN/routers",
        "# AdBlock: surgical domestic + foreign pure-ad rules (0 checkout/payment/deep-link/core-app disruption)",
        "# Apple: ALL Apple servers -> PROXY (captive.apple.com & time.apple.com kept system/DIRECT for iOS connectivity/NTP)",
        "# ============================================================",
    ]
    rule_lines: list[str] = []
    if custom_rules:
        rule_lines.append("# --- 1. Custom Rules (custom-rules.txt) ---")
        rule_lines.extend(custom_rules)
    rule_lines.extend([
        "# --- 2. LAN, Private/CGNAT IPs & Domestic High-Bandwidth CDN Direct ---",
        f"RULE-SET,{REPO_RAW_BASE}/rules/lite/DirectPriority.list,DIRECT",
        "# --- 3. Strict Domestic & Foreign Pure-Ad Block ---",
        f"RULE-SET,{REPO_RAW_BASE}/rules/lite/Reject.list,REJECT",
        "# --- 4. Priority Overseas Services (Apple All-Proxy / CapCut / TikTok / Overseas AI / GitHub) ---",
        f"RULE-SET,{REPO_RAW_BASE}/rules/lite/ProxyPriority.list,PROXY",
        "# --- 5. Domestic Ecosystem Direct ---",
        f"RULE-SET,{REPO_RAW_BASE}/rules/lite/China.list,DIRECT",
        "# --- 6. Overseas Complement Proxy ---",
        f"RULE-SET,{REPO_RAW_BASE}/rules/lite/Global.list,PROXY",
        "# --- 7. Unknown Domain IP Fallback & Final ---",
        "GEOIP,CN,DIRECT",
        "FINAL,PROXY,force-remote-dns",
    ])

    result_lines: list[str] = list(header)
    for sec_name, sec_lines in sections:
        if sec_name == "__HEADER__":
            continue
        low = sec_name.lower()
        if low == "proxy group":
            continue
        result_lines.append(f"[{sec_name}]")
        if low == "general":
            result_lines.extend(patch_general_section(sec_lines))
        elif low == "host":
            result_lines.extend(patch_host_section(sec_lines))
        elif low == "rule":
            result_lines.extend(rule_lines)
        elif low in ("url rewrite", "mitm"):
            result_lines.append("# Kept empty by default (no HTTPS decryption required).")
        else:
            result_lines.extend(sec_lines)
    return "\n".join(result_lines).rstrip() + "\n"


def generate_qrcode(fname: str) -> None:
    try:
        import qrcode  # type: ignore
    except ImportError:
        print("[WARN] qrcode package not installed; skipping QR PNG generation.")
        return
    QR_DIR.mkdir(parents=True, exist_ok=True)
    img = qrcode.make(f"{REPO_RAW_BASE}/{fname}")
    img.save(QR_DIR / f"{fname.replace('.conf', '')}.png")
    print(f"[OK] Generated QR code: qrcodes/{fname.replace('.conf', '')}.png")


def main() -> None:
    TMP_DIR.mkdir(parents=True, exist_ok=True)
    prev_manifest = ROOT / "manifest.json"
    prev_data = {}
    if prev_manifest.is_file():
        prev_text = prev_manifest.read_text(encoding="utf-8")
        (TMP_DIR / "prev_manifest.json").write_text(prev_text, encoding="utf-8")
        try:
            prev_data = json.loads(prev_text)
        except Exception:
            prev_data = {}

    print("Fetching upstream Shadowrocket lazy.conf (with anti-poison & cache fallback)...")
    lazy_text, lazy_fallback = fetch_upstream_lazy()

    print("Mirroring & sanitizing all upstream RULE-SET files into upstream/mirrors/...")
    url_to_name, mirror_stats = mirror_rulesets(lazy_text)
    print(f"[OK] Mirrored {len(mirror_stats)} upstream rulesets.")

    print("Building MicrosoftCN.list (exact Office/Update CDN + Sukka local cache fallback)...")
    ms_cn_lines, ms_cn_fallback = build_microsoft_cn()
    print(f"[OK] MicrosoftCN.list: {len(ms_cn_lines)} rules (fallback={ms_cn_fallback}).")

    mirrored_paths = (
        [MIRRORS_DIR / fn for fn in mirror_stats]
        + [RULES_DIR / "AppleOverseas.list", MIRRORS_DIR / "MicrosoftCN.list"]
    )
    print("Compiling daily direct & proxy supplements (with per-source cache fallback)...")
    n_dir, n_prx, supp_fb_raw = build_supplements(ROOT / "v2fly-data" / "data", mirrored_paths)
    print(f"[OK] Supplements compiled: direct={n_dir}, proxy={n_prx}, fallbacks={len(supp_fb_raw)}")

    custom_rules = load_custom_rules()
    prev_ad_count = int(prev_data.get("adblock_rules", 0))
    ad_rules, protected_dropped, ad_fallback = build_strict_adblock_rules(custom_rules, prev_ad_count=prev_ad_count)
    print(f"[OK] Compiled {len(ad_rules)} surgical pure-ad rules ({protected_dropped} protected domains stripped, fallback={ad_fallback}).")

    known_assigned = (
        {"Lan.list", "SteamCN.list", "MicrosoftCN.list", "AppleOverseas.list"}
        | set(OVERSEAS_DEDICATED_FILES)
        | set(DOMESTIC_ECOSYSTEM_FILES)
        | set(POST_ADBLOCK_OVERSEAS_FILES)
    )
    extra_direct: list[str] = []
    extra_proxy: list[str] = []
    seen_extra: set[str] = set()
    for raw in lazy_text.splitlines():
        m = RULESET_RE.match(raw.strip())
        if not m:
            continue
        fn = url_to_name.get(m.group(1))
        if not fn or fn in known_assigned or fn in seen_extra:
            continue
        seen_extra.add(fn)
        if m.group(2).upper() == "DIRECT":
            extra_direct.append(fn)
        else:
            extra_proxy.append(fn)

    lite_counts = build_lite_rulesets(ad_rules, extra_direct, extra_proxy)
    print(f"[OK] Built 5 unified Lite rulesets in rules/lite/: {lite_counts}")

    rendered = build_unified_config(lazy_text, custom_rules)
    (ROOT / "lazy-dns-ad.conf").write_text(rendered, encoding="utf-8")
    print(f"[OK] Wrote unified lazy-dns-ad.conf ({len(rendered.splitlines())} lines, {len(rendered.encode('utf-8')) / 1024:.1f}KB)")

    # Compute deterministic fingerprint across lazy-dns-ad.conf and all 5 rules/lite/*.list tables
    fp_hasher = hashlib.sha256()
    for fp_path in [
        ROOT / "lazy-dns-ad.conf",
        LITE_RULES_DIR / "DirectPriority.list",
        LITE_RULES_DIR / "Reject.list",
        LITE_RULES_DIR / "ProxyPriority.list",
        LITE_RULES_DIR / "China.list",
        LITE_RULES_DIR / "Global.list",
    ]:
        fp_hasher.update(fp_path.read_bytes())
    content_fingerprint = fp_hasher.hexdigest()

    qr_path = QR_DIR / "lazy-dns-ad.png"
    if not qr_path.is_file():
        generate_qrcode("lazy-dns-ad.conf")

    now_dt = datetime.now(timezone.utc)
    now_utc = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    def _hours_since(iso_ts: str | None) -> float:
        if not iso_ts or iso_ts == "unknown":
            return 0.0
        try:
            dt = datetime.strptime(iso_ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
            return round(max(0.0, (now_dt - dt).total_seconds() / 3600.0), 2)
        except Exception:
            return 0.0

    def _track_single(is_fb: bool, fail_key: str, ok_key: str, streak_key: str) -> tuple[str | None, str, int, float]:
        if is_fb:
            first_fail = prev_data.get(fail_key) or now_utc
            last_ok = prev_data.get(ok_key) or prev_data.get("built_at_utc") or now_utc
            streak = int(prev_data.get(streak_key, 0)) + 1
            return first_fail, last_ok, streak, _hours_since(first_fail)
        return None, now_utc, 0, 0.0

    lazy_first_fail, last_ok_utc, fallback_streak, fallback_age_hours = _track_single(
        lazy_fallback, "first_failure_at", "last_success_at", "consecutive_failures"
    )
    ms_first_fail, ms_last_ok, ms_streak, ms_fb_hours = _track_single(
        ms_cn_fallback, "microsoft_cn_first_failure_at", "microsoft_cn_last_ok_utc", "microsoft_cn_consecutive_failures"
    )
    ad_first_fail, ad_last_ok, ad_streak, ad_fb_hours = _track_single(
        ad_fallback, "adblock_first_failure_at", "adblock_last_ok_utc", "adblock_consecutive_failures"
    )

    prev_file_fb = prev_data.get("mirrored_fallback_files") or {}
    mirrored_fallback_files: dict[str, dict] = {}
    for fn, st in mirror_stats.items():
        if st.get("reused_local_mirror"):
            prev_rec = prev_file_fb.get(fn) or {}
            first_fail = prev_rec.get("first_failed_at") or now_utc
            mirrored_fallback_files[fn] = {
                "first_failed_at": first_fail,
                "consecutive_failures": int(prev_rec.get("consecutive_failures", 0)) + 1,
                "fallback_age_hours": _hours_since(first_fail),
                "last_success_rule_count": int(prev_rec.get("last_success_rule_count", st.get("rules", 0))),
            }

    prev_supp_fb = prev_data.get("supplement_fallback_files") or {}
    supplement_fallback_files: dict[str, dict] = {}
    for fn, st in supp_fb_raw.items():
        prev_rec = prev_supp_fb.get(fn) or {}
        first_fail = prev_rec.get("first_failed_at") or now_utc
        supplement_fallback_files[fn] = {
            "first_failed_at": first_fail,
            "consecutive_failures": int(prev_rec.get("consecutive_failures", 0)) + 1,
            "fallback_age_hours": _hours_since(first_fail),
            "last_success_count": int(prev_rec.get("last_success_count", st.get("count", 0))),
        }

    any_fallback = bool(
        lazy_fallback or ad_fallback or ms_cn_fallback or mirrored_fallback_files or supplement_fallback_files
    )
    prev_all_clean = (
        prev_data.get("schema_version") == 8
        and prev_data.get("upstream_lazy_status") == "ok"
        and prev_data.get("adblock_status") == "ok"
        and prev_data.get("microsoft_cn_status") == "ok"
        and int(prev_data.get("mirrored_fallback_count", 0)) == 0
        and int(prev_data.get("supplement_fallback_count", 0)) == 0
    )

    if not any_fallback and prev_all_clean and prev_data.get("content_fingerprint") == content_fingerprint:
        print("[OK] All upstreams healthy & output fingerprint unchanged; keeping manifest.json untouched (0 no-op commits).")
    else:
        manifest = {
            "schema_version": 8,
            "built_at_utc": now_utc,
            "edition": "unified-single-rule-v4.5",
            "content_fingerprint": content_fingerprint,
            "adblock_scope": "domestic-and-foreign-strict-pure-ads",
            "upstream_lazy_status": "fallback" if lazy_fallback else "ok",
            "first_failure_at": lazy_first_fail,
            "last_success_at": last_ok_utc,
            "consecutive_failures": fallback_streak,
            "fallback_age_hours": fallback_age_hours,
            "adblock_status": "fallback" if ad_fallback else "ok",
            "adblock_first_failure_at": ad_first_fail,
            "adblock_last_ok_utc": ad_last_ok,
            "adblock_consecutive_failures": ad_streak,
            "adblock_fallback_age_hours": ad_fb_hours,
            "microsoft_cn_status": "fallback" if ms_cn_fallback else "ok",
            "microsoft_cn_first_failure_at": ms_first_fail,
            "microsoft_cn_last_ok_utc": ms_last_ok,
            "microsoft_cn_consecutive_failures": ms_streak,
            "microsoft_cn_fallback_age_hours": ms_fb_hours,
            "microsoft_cn_rules": len(ms_cn_lines),
            "mirrored_fallback_count": len(mirrored_fallback_files),
            "mirrored_fallback_files": mirrored_fallback_files,
            "supplement_fallback_count": len(supplement_fallback_files),
            "supplement_fallback_files": supplement_fallback_files,
            "mirrored_rulesets": len(mirror_stats),
            "lite_ruleset_counts": lite_counts,
            "supplement_direct": n_dir,
            "supplement_proxy": n_prx,
            "adblock_rules": len(ad_rules),
            "protected_business_stripped": protected_dropped,
            "custom_rules": len(custom_rules),
            "outputs": ["lazy-dns-ad.conf"],
        }
        (ROOT / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("[DONE] Build v4.5 Unified Lite completed successfully.")


if __name__ == "__main__":
    main()
