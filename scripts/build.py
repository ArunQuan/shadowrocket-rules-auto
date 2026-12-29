#!/usr/bin/env python3
"""Build 4 self-hosted, OOM-safe, DNS-leak-proof Shadowrocket configs (v3 architecture).

Outputs:
  - lazy-dns.conf          (no proxy-group, base)
  - lazy-dns-ad.conf       (no proxy-group, with lightweight foreign-only AdBlock RULE-SET)
  - lazy-dns-group.conf    (with proxy-group, base)
  - lazy-dns-group-ad.conf (with proxy-group, with lightweight foreign-only AdBlock RULE-SET)
  - rules/*.list           (sanitized mirrored RULE-SETs with guaranteed no-resolve on all IP rules)
  - rules/MicrosoftCN.list (domestic Microsoft update/CDN direct offload)
  - rules/AdBlockForeign.list (lightweight, domestic-stripped foreign adblock RULE-SET)
  - rules/SupplementDirect.list & rules/SupplementProxy.list (daily diff supplements)
  - qrcodes/*.png          (QR codes for direct scanning in Shadowrocket)
  - manifest.json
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
UPSTREAM_CACHE_DIR = ROOT / "upstream"
QR_DIR = ROOT / "qrcodes"
TMP_DIR = ROOT / "tmp"

REPO_RAW_BASE = "https://raw.githubusercontent.com/ArunQuan/shadowrocket-rules-auto/main"

UPSTREAM_LAZY = "https://johnshall.github.io/Shadowrocket-ADBlock-Rules-Forever/lazy.conf"
UPSTREAM_LAZY_GROUP = "https://johnshall.github.io/Shadowrocket-ADBlock-Rules-Forever/lazy_group.conf"

# High-precision, zero-false-positive upstream sources (v4)
SUKKA_MICROSOFT_CDN = "https://ruleset.skk.moe/List/non_ip/microsoft_cdn.conf"
AWAVENUE_ONLY_ADS_RULESET = (
    "https://raw.githubusercontent.com/TG-Twilight/AWAvenue-Ads-Rule/main/Filters/"
    "AWAvenue-Ads-Rule-Surge-RULE-SET-Only.Ads.list"
)

ACL4SSR_CHINA_DOMAIN = "https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/ChinaDomain.list"
ACL4SSR_PROXY_LITE = "https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/ProxyLite.list"
ACL4SSR_GFW = "https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/ProxyGFWlist.list"
GFWLIST_URL = "https://raw.githubusercontent.com/gfwlist/gfwlist/master/gfwlist.txt"

# Ultra-low-latency DNS:
# - Overseas/unknown: pure-IP DoH over #proxy tunnel (zero DNS leak, zero bootstrap delay)
# - Domestic/node: pure-IP AliDNS/DNSPod UDP first (3-15ms, skips mobile TLS handshake) + DoH backup
PROXY_DOH = "https://1.1.1.1/dns-query#proxy,https://8.8.8.8/dns-query#proxy"
PROXY_FALLBACK_DOH = "https://8.8.8.8/dns-query#proxy,https://1.1.1.1/dns-query#proxy"
CN_DOH = "223.5.5.5,119.29.29.29,https://223.5.5.5/dns-query"

REGION_REGEX_EXTRAS = {
    "香港节点": ["HKG", "HK-", "_HK", "HongKong"],
    "台湾节点": ["TPE", "TW-", "_TW", "KHH"],
    "日本节点": ["NRT", "KIX", "TYO", "OSA", "JP-", "_JP"],
    "新加坡节点": ["SIN", "SG-", "_SG", "Singapore"],
    "韩国节点": ["ICN", "SEL", "KR-", "_KR", "Seoul"],
    "美国节点": [
        "San Jose", "圣何塞", "Dallas", "达拉斯", "Miami", "迈阿密",
        "Ashburn", "阿什本", "Virginia", "弗吉尼亚", "Oregon", "俄勒冈",
        "Denver", "丹佛", "Colorado", "科罗拉多", "California", "加州",
        "Jacksonville", "杰克逊维尔", "Irvine", "尔湾", "Seattle",
        "LAX", "NYC", "SJC", "DFW", "美西", "美东", "家宽", "US-", "_US",
    ],
}

PRIVATE_IP_DIRECT_RULES = [
    "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
    "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
    "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
    "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
    "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve",
    "IP-CIDR,169.254.0.0/16,DIRECT,no-resolve",
    "IP-CIDR6,::1/128,DIRECT,no-resolve",
    "IP-CIDR6,fc00::/7,DIRECT,no-resolve",
    "IP-CIDR6,fe80::/10,DIRECT,no-resolve",
]

# Core Microsoft domestic update/CDN/connectivity domains (avoids burning VPS bandwidth on OS updates)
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
    "s-msedge.net",
    "msecnd.net",
]

# Core Chinese short-video/image/cloud CDNs that MUST stay direct (prevents broken images in CN apps)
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
]

# 100% pure ad-serving networks (NO analytics, NO tag managers, NO checkout/affiliate/captcha/CDN).
FOREIGN_AD_CORE_DOMAINS = (
    "doubleclick.net",
    "doubleclick-cn.net",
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

# Hard allowlist: NEVER block e-commerce, checkout, payment, captcha, auth, image CDNs, or site analytics.
ADBLOCK_PROTECTED_EXACT = {
    "img2.360buyimg.com",
    "mapi.m.jd.com",
    "kepler.jd.com",
    "hybrid.miniapp.taobao.com",
    "wcp.taobao.com",
    "baichuan-sdk.taobao.com",
    "baichuan-sdk.alicdn.com",
    "gvideo.qpic.cn",
    "adjust.cn",
    "static.cloudflareinsights.com",
    "collector.github.com",
    "www.googletagmanager.com",
    "googletagmanager.com",
    "www.google-analytics.com",
    "google-analytics.com",
    "app-measurement.com",
}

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

# Domains wrongly embedded in upstream China.list that belong to overseas services (must not hijack proxy)
CHINA_LIST_FORCE_STRIP = {
    "google.cn",
    "g.cn",
    "1drv.ms",
    "avail.googleflights.net",
    "firebase-settings.crashlytics.com",
    "clickserve.cc-dt.com",
    "clickserver.googleads.com",
    "dartsearch-cn.net",
    "app-analytics-services.com",
} | set(FOREIGN_AD_CORE_DOMAINS)

DOMESTIC_RULESET_NAMES = (
    "China.list",
    "SupplementDirect.list",
    "MicrosoftCN.list",
    "SteamCN.list",
    "DouYin.list",
    "WeChat.list",
    "XiaoHongShu.list",
    "BiliBili.list",
    "Baidu.list",
    "DouBan.list",
    "Sina.list",
    "Zhihu.list",
    "NetEaseMusic.list",
    "Apple.list",
    "Lan.list",
)

CN_AD_PROTECTED_KEYWORDS = (
    "baidu", "bdstatic", "bdimg", "taobao", "tmall", "alicdn", "aliyun", "alipay", "mmstat",
    "qq.com", "gtimg", "qpic", "qlogo", "wechat", "weixin", "tencent", "qcloud",
    "douyin", "byteimg", "bytedance", "byted", "toutiao", "pstatp", "snssdk", "zjcdn", "volccdn", "volces",
    "kuaishou", "kwimgs", "yximgs", "gifshow", "kwaicdn",
    "xiaohongshu", "xhscdn", "xhslink", "bilibili", "hdslb", "bilivideo", "biliapi",
    "weibo", "sina", "zhihu", "douban", "meituan", "dianping", "pinduoduo", "pddpic", "yangkeduo",
    "jd.com", "360buy", "163.com", "126.net", "netease", "youku", "ykimg", "iqiyi", "qy.net", "mgtv",
    "sohu", "ifeng", "qihoo", "huawei", "hicloud", "xiaomi", "miui", "mi.com", "oppo", "heytap", "vivo",
    "umeng", "cnzz", "getui", "igexin", "jpush", "jiguang", "sensorsdata", "growingio", "talkingdata",
    "amap", "autonavi", "ctrip", "12306", "unionpay", "cmbchina", "icbc", "ccb", "abchina", "bankcomm",
    "dftoutiao", "58.com", "ganji", "csdn", "jianshu", "kugou", "kuwo", "ximalaya", "wps", "kingsoft",
)

# Canonical rule ordering (Sukka / Aethersailor layered order):
#   1. Custom -> 2. LAN -> 3. SteamCN & MicrosoftCN -> 4. AppleOverseas
#   -> 5. Overseas Dedicated Services -> 6. Domestic Ecosystem (zero CN disruption)
#   -> 7. Foreign-Only AdBlock (optional) -> 8. Google / Microsoft / TikTok / Global / SupplementProxy
#   -> 9. GEOIP,CN,DIRECT -> FINAL,PROXY,force-remote-dns
OVERSEAS_DEDICATED_RULESETS: list[tuple[str, str, str]] = [
    ("Apple.list", "苹果服务", "PROXY"),
    ("AI.list", "AI", "PROXY"),
    ("YouTube.list", "YouTube", "PROXY"),
    ("Netflix.list", "Netflix", "PROXY"),
    ("Disney.list", "Disney+", "PROXY"),
    ("HBO.list", "Max", "PROXY"),
    ("Spotify.list", "Spotify", "PROXY"),
    ("TikTok.list", "TikTok", "PROXY"),
    ("Telegram.list", "Telegram", "PROXY"),
    ("PayPal.list", "PayPal", "PROXY"),
    ("Twitter.list", "Twitter", "PROXY"),
    ("Facebook.list", "Facebook", "PROXY"),
    ("Amazon.list", "Amazon", "PROXY"),
    ("Sony.list", "游戏平台", "PROXY"),
    ("Nintendo.list", "游戏平台", "PROXY"),
    ("Epic.list", "游戏平台", "PROXY"),
    ("Steam.list", "游戏平台", "PROXY"),
    ("GitHub.list", "PROXY", "PROXY"),
]

DOMESTIC_ECOSYSTEM_RULESETS: list[tuple[str, str, str]] = [
    ("BiliBili.list", "哔哩哔哩", "DIRECT"),
    ("NetEaseMusic.list", "DIRECT", "DIRECT"),
    ("Baidu.list", "DIRECT", "DIRECT"),
    ("DouBan.list", "DIRECT", "DIRECT"),
    ("WeChat.list", "DIRECT", "DIRECT"),
    ("Sina.list", "DIRECT", "DIRECT"),
    ("Zhihu.list", "DIRECT", "DIRECT"),
    ("XiaoHongShu.list", "DIRECT", "DIRECT"),
    ("DouYin.list", "DIRECT", "DIRECT"),
    ("China.list", "DIRECT", "DIRECT"),
    ("SupplementDirect.list", "DIRECT", "DIRECT"),
]

POST_ADBLOCK_OVERSEAS_RULESETS: list[tuple[str, str, str]] = [
    ("Google.list", "谷歌服务", "PROXY"),
    ("Microsoft.list", "微软服务", "PROXY"),
    ("Game.list", "游戏平台", "PROXY"),
    ("Global.list", "PROXY", "PROXY"),
    ("SupplementProxy.list", "PROXY", "PROXY"),
]

RULESET_RE = re.compile(r"^RULE-SET,(https://[^,\s]+),([^,\s]+)(?:,.*)?$")
IP_RULE_RE = re.compile(r"^(IP-CIDR|IP-CIDR6|IP6-CIDR|IP-ASN|GEOIP),", re.I)
DOMAIN_TOKEN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
IPV4_PREFIX_KW_RE = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.$")
DROP_RULE_TYPES = {"USER-AGENT", "URL-REGEX", "PROCESS-NAME"}
SKIP_PROXY_DROP = {"www.baidu.com", "www.163.com"}


def fetch_text(url: str, retries: int = 3) -> str:
    last_err: Exception | None = None
    for attempt in range(1, retries + 1):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (shadowrocket-rules-auto/4.1)"})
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


def validate_upstream_config(text: str, *, require_groups: bool) -> None:
    if len(text) < 4096:
        raise RuntimeError(f"Upstream config suspiciously small ({len(text)} bytes)")
    if "[General]" not in text or "[Rule]" not in text:
        raise RuntimeError("Upstream config missing required [General] or [Rule] section")
    if require_groups and "[Proxy Group]" not in text:
        raise RuntimeError("Upstream group config missing [Proxy Group] section")


def fetch_upstream_config(url: str, cache_name: str, fallback_generated: Path, *, require_groups: bool) -> tuple[str, bool]:
    """Fetch upstream Johnshall config with strict anti-poison check & graceful fallback to local cache.

    Returns (text, used_fallback).
    """
    UPSTREAM_CACHE_DIR.mkdir(parents=True, exist_ok=True)
    cache_path = UPSTREAM_CACHE_DIR / cache_name
    try:
        text = fetch_text(url)
        validate_upstream_config(text, require_groups=require_groups)
        cache_path.write_text(text.replace("\r\n", "\n"), encoding="utf-8")
        print(f"[OK] Fetched upstream {cache_name} ({len(text)} bytes) & refreshed cache.")
        return text, False
    except Exception as exc:
        print(f"[WARN] Upstream {cache_name} poisoned or unreachable ({exc}); attempting safe fallback...")
        for cand in (cache_path, fallback_generated):
            if cand.is_file():
                cached = cand.read_text(encoding="utf-8", errors="replace")
                try:
                    validate_upstream_config(cached, require_groups=require_groups)
                    print(f"[WARN] Using verified local fallback: {cand.relative_to(ROOT)} ({len(cached)} bytes)")
                    return cached, True
                except Exception as cerr:
                    print(f"[WARN] Fallback {cand} invalid ({cerr}); trying next...")
        raise RuntimeError(f"No valid upstream or cached fallback available for {cache_name}: {exc}") from exc


def split_sections(text: str) -> list[tuple[str, list[str]]]:
    """Parse INI-like Shadowrocket config into ordered (section_name, lines) list."""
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
    """Normalize IPv6 CIDR type and ensure every IP-based rule carries ,no-resolve."""
    stripped = line.strip()
    if not stripped or stripped.startswith("#") or stripped.startswith(";"):
        return line, False
    if not IP_RULE_RE.match(stripped):
        return line, False
    code_part = stripped.split("#", 1)[0].strip()
    parts = [p.strip() for p in code_part.split(",")]
    rtype = parts[0].upper()
    changed = False
    # Fix IPv6 addresses mistakenly tagged as IP-CIDR (found in upstream China.list)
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
    """Clean upstream ruleset lines: fix IPv6/no-resolve, convert bogus IP keywords, strip MITM-only noise."""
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

        # 1. Strip rules ineffective without MITM or non-iOS (USER-AGENT / URL-REGEX / PROCESS-NAME)
        if rtype in DROP_RULE_TYPES:
            cleaned_noise += 1
            continue

        # 2. Convert WeChat's 233 bogus `DOMAIN-KEYWORD,101.226.129.` entries to fast IP-CIDR/24
        if rtype == "DOMAIN-KEYWORD":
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

        # 3. File-specific hygiene to eliminate known cross-list hijacks
        if fname == "China.list":
            if rtype == "DOMAIN-KEYWORD" and val.lower() == "microsoft":
                cleaned_noise += 1
                continue
            if rtype in ("DOMAIN", "DOMAIN-SUFFIX") and matches_domain_set(val, CHINA_LIST_FORCE_STRIP):
                cleaned_noise += 1
                continue
        elif fname == "TikTok.list":
            # Strip domestic DouYin / ByteDance APM / AI IDE domains so TikTok.list can safely precede China.list & Microsoft.list
            if rtype in ("DOMAIN", "DOMAIN-SUFFIX") and matches_domain_set(
                val,
                ("snssdk.com", "ibytedtos.com", "bytedapm.com", "marscode.com", "trae.ai", "trae-api-sg.mchost.guru"),
            ):
                cleaned_noise += 1
                continue
        elif fname == "Netflix.list":
            # Strip shared AWS region wildcard so third-party S3 / Apple notary traffic isn't hijacked into Netflix group
            if rtype in ("DOMAIN", "DOMAIN-SUFFIX") and val.lower().strip(".") == "us-west-2.amazonaws.com":
                cleaned_noise += 1
                continue
        elif fname == "Amazon.list":
            # Strip blanket public cloud suffixes (hijacks GitHub Release assets, Apple notary & CloudFront sites into Amazon group)
            if rtype in ("DOMAIN", "DOMAIN-SUFFIX") and val.lower().strip(".") in (
                "amazonaws.com",
                "amazonaws.com.cn",
                "cloudfront.net",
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


def _recover_upstream_url_from_mirror(path: Path) -> str | None:
    if not path.is_file():
        return None
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines()[:5]:
        m = re.match(r"^#\s*Mirrored\s*&\s*sanitized\s+from\s+(https://\S+)", line.strip())
        if m:
            return m.group(1)
    return None


def mirror_rulesets(lazy_text: str, lazy_group_text: str) -> tuple[dict[str, str], dict[str, dict]]:
    """Download, sanitize, and mirror all upstream RULE-SET files locally under rules/ (503-resilient)."""
    RULES_DIR.mkdir(parents=True, exist_ok=True)
    url_to_local: dict[str, str] = {}
    stats: dict[str, dict] = {}

    reserved = {
        "AppleOverseas.list",
        "MicrosoftCN.list",
        "AdBlockStrict.list",
        "AdBlockForeign.list",
        "SupplementDirect.list",
        "SupplementProxy.list",
    }

    ordered_entries: list[tuple[str, str]] = []  # (config_url, upstream_fetch_url)
    seen_fetch_urls: set[str] = set()
    self_rules_prefix = f"{REPO_RAW_BASE}/rules/"

    for text in (lazy_text, lazy_group_text):
        for raw in text.splitlines():
            m = RULESET_RE.match(raw.strip())
            if not m:
                continue
            cfg_url = m.group(1)
            fetch_url = cfg_url
            if cfg_url.startswith(self_rules_prefix):
                local_name = cfg_url[len(self_rules_prefix):]
                if local_name in reserved:
                    continue
                recovered = _recover_upstream_url_from_mirror(RULES_DIR / local_name)
                if not recovered:
                    continue
                fetch_url = recovered
            if fetch_url not in seen_fetch_urls:
                seen_fetch_urls.add(fetch_url)
                ordered_entries.append((cfg_url, fetch_url))

    if len(ordered_entries) < 10:
        raise RuntimeError(f"Too few upstream RULE-SET entries parsed: {len(ordered_entries)}")

    used_names: set[str] = set(reserved)
    fallback_reused = 0
    for cfg_url, url in ordered_entries:
        fname = url.rsplit("/", 1)[-1]
        if not fname.endswith(".list"):
            fname = f"{fname}.list"
        if fname in used_names:
            stem = fname[:-5]
            h = hashlib.sha256(url.encode("utf-8")).hexdigest()[:6]
            fname = f"{stem}_{h}.list"
        used_names.add(fname)

        target_path = RULES_DIR / fname
        local_url = f"{REPO_RAW_BASE}/rules/{fname}"
        try:
            content = fetch_text(url)
            raw_lines = content.replace("\r\n", "\n").replace("\r", "\n").splitlines()
            cleaned, rule_count, patched_ip, cleaned_noise = sanitize_ruleset_lines(fname, raw_lines)
            if rule_count < 2:
                raise RuntimeError(f"Mirrored ruleset {fname} from {url} has too few rules ({rule_count})")

            header = [
                f"# Mirrored & sanitized from {url}",
                f"# Auto-synced daily: rules={rule_count}, ip_normalized={patched_ip}, noise_stripped={cleaned_noise}",
            ]
            target_path.write_text("\n".join(header + cleaned) + "\n", encoding="utf-8")
            url_to_local[url] = local_url
            url_to_local[cfg_url] = local_url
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
                    print(f"[WARN] Upstream {fname} failed ({exc}); keeping verified local mirror ({existing_count} rules).")
                    url_to_local[url] = local_url
                    url_to_local[cfg_url] = local_url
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
        print(f"[WARN] Total rulesets served from verified local mirror due to upstream errors: {fallback_reused}")
    return url_to_local, stats


def collect_covered_domains(rule_files: list[Path]) -> tuple[set[str], set[str]]:
    """Collect exact and suffix domains already covered by RULE-SETs."""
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
        parent = ".".join(parts[i:])
        if parent in suffix:
            return True
    # Also check single-label TLD suffix (e.g., DOMAIN-SUFFIX,cn)
    if len(parts) >= 2 and parts[-1] in suffix:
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
            if DOMAIN_TOKEN_RE.match(d):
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
        if "*" in host or not DOMAIN_TOKEN_RE.match(host):
            continue
        out.add(host)
    return out


def parse_v2fly_file(v2fly_dir: Path, name: str, seen: set[str] | None = None) -> set[str]:
    if seen is None:
        seen = set()
    if name in seen:
        return set()
    seen.add(name)
    fpath = v2fly_dir / name
    if not fpath.is_file():
        return set()
    out: set[str] = set()
    for raw in fpath.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("include:"):
            inc = line.split(":", 1)[1].strip().split()[0]
            out.update(parse_v2fly_file(v2fly_dir, inc, seen))
            continue
        token = line.split()[0]
        if "@!cn" in line and name in ("cn", "geolocation-cn"):
            continue
        if token.startswith("regexp:") or token.startswith("keyword:"):
            continue
        if ":" in token:
            _, val = token.split(":", 1)
        else:
            val = token
        val = val.lower().strip(".")
        if DOMAIN_TOKEN_RE.match(val):
            out.add(val)
    return out


def collapse_subdomains(domains: set[str]) -> list[str]:
    """Remove subdomains already covered by a parent domain in the same set."""
    kept: set[str] = set()
    for d in sorted(domains, key=lambda x: (x.count("."), x)):
        parts = d.split(".")
        covered = False
        for i in range(1, len(parts) - 1):
            if ".".join(parts[i:]) in kept:
                covered = True
                break
        if not covered:
            kept.add(d)
    return sorted(kept)


def build_microsoft_cn() -> int:
    """Build rules/MicrosoftCN.list from Sukka microsoft_cdn + core Microsoft domestic update domains."""
    domains: set[str] = set(MICROSOFT_CN_CORE_DOMAINS)
    try:
        sukka_txt = fetch_text(SUKKA_MICROSOFT_CDN)
        domains |= parse_clash_domain_list(sukka_txt)
    except Exception as exc:
        print(f"[WARN] Could not fetch Sukka microsoft_cdn ({exc}); falling back to core list.")

    final_domains = collapse_subdomains(domains)
    lines = [
        "# MicrosoftCN.list — Microsoft domestic update/CDN/connectivity offload (DIRECT)",
        "# Sources: Sukka ruleset (non_ip/microsoft_cdn) + core Microsoft CN update/CDN domains",
        f"# Total: {len(final_domains)}",
    ] + [f"DOMAIN-SUFFIX,{d}" for d in final_domains]
    (RULES_DIR / "MicrosoftCN.list").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return len(final_domains)


def build_supplements(v2fly_dir: Path, mirrored_files: list[Path]) -> tuple[int, int]:
    """Build SupplementDirect.list and SupplementProxy.list with proxy-veto, CDN guard & 503 fallback."""
    exact_cov, suffix_cov = collect_covered_domains(mirrored_files)

    def _safe_fetch_parse(url: str, parser, label: str) -> set[str]:
        try:
            return parser(fetch_text(url))
        except Exception as exc:
            print(f"[WARN] Supplement source {label} unavailable ({exc}); degrading gracefully.")
            return set()

    acl_cn = _safe_fetch_parse(ACL4SSR_CHINA_DOMAIN, parse_clash_domain_list, "ACL4SSR-ChinaDomain")
    acl_proxy = _safe_fetch_parse(ACL4SSR_PROXY_LITE, parse_clash_domain_list, "ACL4SSR-ProxyLite")
    acl_gfw = _safe_fetch_parse(ACL4SSR_GFW, parse_clash_domain_list, "ACL4SSR-ProxyGFWlist")
    gfw_domains = _safe_fetch_parse(GFWLIST_URL, parse_gfwlist, "GFWList")

    proxy_candidates = acl_proxy | acl_gfw | gfw_domains
    supp_dir_path = RULES_DIR / "SupplementDirect.list"
    supp_prx_path = RULES_DIR / "SupplementProxy.list"

    if not proxy_candidates and supp_dir_path.is_file() and supp_prx_path.is_file():
        print("[WARN] All remote supplement proxy sources unreachable; keeping existing Supplement*.list.")
        return _count_active_rules(supp_dir_path), _count_active_rules(supp_prx_path)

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

    # Always guarantee core Chinese short-video/image/cloud CDNs are covered by DOMESTIC direct rulesets
    domestic_only_files = [
        RULES_DIR / fn
        for fn, _, _ in DOMESTIC_ECOSYSTEM_RULESETS
        if fn != "SupplementDirect.list" and (RULES_DIR / fn).is_file()
    ]
    cn_exact_cov, cn_suffix_cov = collect_covered_domains(domestic_only_files)
    for cdn in DOMESTIC_CDN_GUARD_DOMAINS:
        if not is_covered(cdn, cn_exact_cov, cn_suffix_cov):
            safe_direct.add(cdn)

    safe_proxy: set[str] = set()
    for d in proxy_candidates:
        if is_covered(d, exact_cov, suffix_cov):
            continue
        if d in DOMESTIC_CDN_GUARD_DOMAINS:
            continue
        safe_proxy.add(d)

    direct_final = collapse_subdomains(safe_direct)
    proxy_final = collapse_subdomains(safe_proxy)

    direct_lines = [
        "# SupplementDirect.list — Auto-compiled daily from ACL4SSR ChinaDomain + v2fly/cn + CN CDN guard",
        "# Excludes any domain already covered by upstream RULE-SETs or flagged by proxy lists.",
        f"# Total: {len(direct_final)}",
    ] + [f"DOMAIN-SUFFIX,{d}" for d in direct_final]
    (RULES_DIR / "SupplementDirect.list").write_text("\n".join(direct_lines) + "\n", encoding="utf-8")

    proxy_lines = [
        "# SupplementProxy.list — Auto-compiled daily from ACL4SSR Proxy/GFW + GFWList",
        "# Excludes any domain already covered by upstream RULE-SETs.",
        f"# Total: {len(proxy_final)}",
    ] + [f"DOMAIN-SUFFIX,{d}" for d in proxy_final]
    (RULES_DIR / "SupplementProxy.list").write_text("\n".join(proxy_lines) + "\n", encoding="utf-8")

    return len(direct_final), len(proxy_final)


def dedupe_global_list(earlier_files: list[Path]) -> int:
    """Remove exact/suffix entries in Global.list already decided by earlier rulesets to save iOS NE memory."""
    global_path = RULES_DIR / "Global.list"
    if not global_path.is_file():
        return 0
    exact_cov, suffix_cov = collect_covered_domains(earlier_files)
    kept: list[str] = []
    removed = 0
    for raw in global_path.read_text(encoding="utf-8").splitlines():
        s = raw.strip()
        if not s or s.startswith("#") or s.startswith(";"):
            kept.append(raw)
            continue
        parts = [p.strip() for p in s.split(",")]
        if len(parts) >= 2 and parts[0].upper() in ("DOMAIN", "DOMAIN-SUFFIX"):
            dom = parts[1].lower().strip(".")
            if is_covered(dom, exact_cov, suffix_cov):
                removed += 1
                continue
        kept.append(raw)
    if removed:
        kept.insert(2, f"# Deduplicated against earlier rulesets: removed {removed} redundant entries")
        global_path.write_text("\n".join(kept) + "\n", encoding="utf-8")
    return removed


def parse_adblock_ruleset_text(text: str) -> tuple[set[str], set[str]]:
    """Parse Surge/Shadowrocket RULE-SET adblock lists into (exact_domains, suffix_domains)."""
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
        if not DOMAIN_TOKEN_RE.match(val):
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
    if any(sub in d for sub in ADBLOCK_PROTECTED_SUBSTRINGS):
        return True
    return False


def build_strict_adblock_ruleset(
    custom_rules: list[str],
) -> tuple[int, int]:
    """Build ultra-lean, zero-false-positive domestic + foreign pure-ad rules/AdBlockStrict.list (~650 rules, ~20KB)."""
    override_domains: set[str] = set()
    for line in custom_rules:
        parts = [p.strip() for p in line.split(",")]
        if len(parts) >= 3 and parts[0].upper() in ("DOMAIN", "DOMAIN-SUFFIX") and parts[2].upper() in ("DIRECT", "PROXY"):
            override_domains.add(parts[1].lower().strip("."))

    raw_exact: set[str] = set(STRICT_CN_AD_FALLBACK_EXACT)
    raw_suffix: set[str] = set(FOREIGN_AD_CORE_DOMAINS)

    sources_loaded: list[str] = []
    try:
        txt = fetch_text(AWAVENUE_ONLY_ADS_RULESET)
        ex, sf = parse_adblock_ruleset_text(txt)
        raw_exact |= ex
        raw_suffix |= sf
        sources_loaded.append(f"AWAvenue-Only.Ads({len(ex) + len(sf)})")
    except Exception as exc:
        print(f"[WARN] AdBlock source AWAvenue-Only.Ads unavailable ({exc}); using built-in fallback core.")

    kept_suffix_raw: set[str] = set()
    kept_exact_raw: set[str] = set()
    protected_dropped = 0

    for d in raw_suffix:
        if d in override_domains:
            continue
        if is_protected_from_adblock(d):
            protected_dropped += 1
            continue
        kept_suffix_raw.add(d)

    collapsed_suffix = collapse_subdomains(kept_suffix_raw)
    collapsed_suffix_set = set(collapsed_suffix)

    for d in raw_exact:
        if d in override_domains:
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

    if len(final_rules) < 200:
        raise RuntimeError(f"Unexpectedly low AdBlockStrict rule count: {len(final_rules)}")

    header = [
        "# AdBlockStrict.list — Ultra-lean domestic + foreign pure-ad RULE-SET (v4)",
        f"# Sources: {', '.join(sources_loaded) or 'built-in'} + verified pure foreign ad networks",
        f"# Protected e-commerce/payment/CDN/analytics stripped: {protected_dropped} | Kept pure ads: {len(final_rules)}",
    ]
    payload = "\n".join(header + final_rules) + "\n"
    (RULES_DIR / "AdBlockStrict.list").write_text(payload, encoding="utf-8")
    # Keep AdBlockForeign.list in sync as a seamless backward-compat alias for older .conf clients
    (RULES_DIR / "AdBlockForeign.list").write_text(payload, encoding="utf-8")
    return len(final_rules), protected_dropped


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
    """Apply strict pure-IP DoH DNS leak prevention, CGNAT bypass, and proxy-only QUIC block."""
    out: list[str] = []
    seen_keys: set[str] = set()

    overrides = {
        "dns-server": PROXY_DOH,
        "direct-dns-server": CN_DOH,
        "proxy-dns-server": CN_DOH,
        "fallback-dns-server": PROXY_FALLBACK_DOH,
        "dns-fallback-system": "false",
        "dns-direct-system": "false",
        "allow-dns-all": "false",
        "allow-dns-svcb": "false",
        "block-quic": "all-proxy",
        "ipv6": "false",
        "prefer-ipv6": "false",
    }

    for raw in lines:
        s = raw.strip()
        if not s or s.startswith("#") or s.startswith(";"):
            out.append(raw)
            continue
        if "=" in s:
            k, v = s.split("=", 1)
            key = k.strip().lower()
            val = v.strip()
            if key == "skip-proxy":
                items = [it.strip() for it in val.split(",") if it.strip() and it.strip().lower() not in SKIP_PROXY_DROP]
                if "100.64.0.0/10" not in items:
                    items.append("100.64.0.0/10")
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
        out.append("# [Auto v3 DNS Leak-Prevention & Pure-IP DoH Patch]")
        for k in missing:
            out.append(f"{k} = {overrides[k]}")

    return out


def enhance_proxy_group_section(lines: list[str]) -> list[str]:
    """Add AppleOverseas group, stabilize url-test tolerance=50, and expand regional node regexes."""
    out: list[str] = []
    has_apple_overseas = False
    inserted_apple_overseas = False

    for raw in lines:
        s = raw.strip()
        if not s or s.startswith("#") or s.startswith(";") or "=" not in s:
            out.append(raw)
            continue

        group_name = s.split("=", 1)[0].strip()
        if group_name == "苹果海外":
            has_apple_overseas = True

        # Insert 苹果海外 right before 苹果服务, and default 苹果服务 itself to PROXY (all Apple servers via proxy)
        if group_name == "苹果服务":
            if not has_apple_overseas and not inserted_apple_overseas:
                out.append(
                    "苹果海外 = select,PROXY,美国节点,香港节点,台湾节点,日本节点,新加坡节点,韩国节点,policy-select-name=PROXY"
                )
                inserted_apple_overseas = True
            out.append(
                "苹果服务 = select,PROXY,美国节点,香港节点,台湾节点,日本节点,新加坡节点,韩国节点,DIRECT,policy-select-name=PROXY"
            )
            continue

        patched = raw.rstrip()
        # Prevent constant node flapping on 1ms jitter (breaks AI sessions & payments)
        if "url-test" in patched and "tolerance=0" in patched:
            patched = patched.replace("tolerance=0", "tolerance=50")

        extras = REGION_REGEX_EXTRAS.get(group_name)
        if extras and "policy-regex-filter=" in patched:
            existing_tokens = set(patched.split("policy-regex-filter=", 1)[1].split("|"))
            to_add = [tok for tok in extras if tok not in existing_tokens]
            if to_add:
                patched = patched + "|" + "|".join(to_add)

        out.append(patched)

    if not has_apple_overseas and not inserted_apple_overseas:
        out.append(
            "苹果海外 = select,PROXY,美国节点,香港节点,台湾节点,日本节点,新加坡节点,韩国节点,policy-select-name=PROXY"
        )

    return out


def patch_host_section(lines: list[str]) -> list[str]:
    """Keep minimal safe [Host] entries without forcing *.apple.com onto system DNS (which breaks AppleOverseas)."""
    out: list[str] = []
    for raw in lines:
        s = raw.strip()
        low = s.lower()
        # Strip blanket *.apple.com / *.icloud.com = server:system so AppleOverseas uses remote proxy DNS
        if low.startswith("*.apple.com") or low.startswith("*.icloud.com"):
            continue
        out.append(raw)
    joined = "\n".join(out)
    if "captive.apple.com" not in joined:
        out.append("captive.apple.com = server:system")
    if "time.apple.com" not in joined:
        out.append("time.apple.com = server:system")
    if "localhost" not in joined:
        out.append("localhost = 127.0.0.1")
    return out


def build_rule_section(
    *,
    available_files: set[str],
    custom_rules: list[str],
    include_adblock: bool,
    with_groups: bool,
    upstream_rule_lines: list[str],
    url_to_local: dict[str, str],
) -> list[str]:
    """Emit canonical layered [Rule] section (v3 architecture)."""
    rules: list[str] = []
    emitted_files: set[str] = set()

    def add_ruleset(fname: str, policy: str) -> None:
        if fname not in available_files:
            raise RuntimeError(f"Required ruleset file missing during config assembly: {fname}")
        rules.append(f"RULE-SET,{REPO_RAW_BASE}/rules/{fname},{policy}")
        emitted_files.add(fname)

    # Layer 1: User custom rules (highest priority)
    if custom_rules:
        rules.append("# --- 1. Custom Rules (custom-rules.txt) ---")
        rules.extend(custom_rules)

    # Layer 2: Private & LAN direct at the very top (never traverse 100k+ rules for LAN traffic)
    rules.append("# --- 2. Private & LAN Direct (Top Priority) ---")
    add_ruleset("Lan.list", "DIRECT")
    rules.extend(PRIVATE_IP_DIRECT_RULES)

    # Layer 3: Domestic high-bandwidth CDN direct offload (SteamCN & MicrosoftCN)
    rules.append("# --- 3. Domestic High-Bandwidth CDN Direct (SteamCN & MicrosoftCN) ---")
    add_ruleset("SteamCN.list", "DIRECT")
    add_ruleset("MicrosoftCN.list", "DIRECT")

    # Layer 3.5: Optional ultra-lean domestic + foreign pure-ad RULE-SET (zero e-commerce/payment/CDN false positives)
    if include_adblock:
        rules.append("# --- 3.5. Strict Domestic & Foreign Pure-Ad Block (AWAvenue Only.Ads + Core, 0 Checkout/CDN Disruption) ---")
        add_ruleset("AdBlockStrict.list", "REJECT")

    # Layer 4: Apple overseas-only services (dual-account optimization)
    rules.append("# --- 4. Apple Overseas-Only Services (Dual-Account Optimization) ---")
    add_ruleset("AppleOverseas.list", "苹果海外" if with_groups else "PROXY")

    # Layer 5: Dedicated overseas services (AI / Streaming / Social / Tech)
    rules.append("# --- 5. Dedicated Overseas Services ---")
    google_policy = "谷歌服务" if with_groups else "PROXY"
    # Pin Google CN redirect domains ahead of China.list (which carries DOMAIN-SUFFIX,cn)
    rules.append(f"DOMAIN-SUFFIX,google.cn,{google_policy}")
    rules.append(f"DOMAIN-SUFFIX,g.cn,{google_policy}")
    for fname, grp_policy, base_policy in OVERSEAS_DEDICATED_RULESETS:
        if fname in available_files:
            add_ruleset(fname, grp_policy if with_groups else base_policy)

    # Layer 6: Domestic ecosystem direct
    rules.append("# --- 6. Domestic Ecosystem Direct ---")
    for fname, grp_policy, base_policy in DOMESTIC_ECOSYSTEM_RULESETS:
        if fname in available_files:
            add_ruleset(fname, grp_policy if with_groups else base_policy)

    # Layer 7: Remaining overseas services (Google, Microsoft, TikTok, Global)
    rules.append("# --- 7. Remaining Overseas Services & Supplements ---")
    for fname, grp_policy, base_policy in POST_ADBLOCK_OVERSEAS_RULESETS:
        if fname in available_files:
            add_ruleset(fname, grp_policy if with_groups else base_policy)

    # Preserve any brand-new upstream RULE-SET added by Johnshall in the future
    extra_upstream: list[str] = []
    for raw in upstream_rule_lines:
        s = raw.strip()
        m = RULESET_RE.match(s)
        if not m:
            continue
        up_url, policy = m.group(1), m.group(2)
        local_url = url_to_local.get(up_url)
        if not local_url:
            continue
        fname = local_url.rsplit("/", 1)[-1]
        if fname not in emitted_files:
            extra_upstream.append(f"RULE-SET,{local_url},{policy}")
            emitted_files.add(fname)
    if extra_upstream:
        rules.append("# --- 8b. Additional Mirrored Upstream Rulesets ---")
        rules.extend(extra_upstream)

    # Layer 9: Unknown domain IP fallback & final catch-all
    rules.append("# --- 9. Unknown Domain IP Fallback & Final ---")
    rules.append("GEOIP,CN,DIRECT")
    rules.append("FINAL,PROXY,force-remote-dns")
    return rules


def build_config(
    *,
    upstream_text: str,
    url_to_local: dict[str, str],
    available_files: set[str],
    custom_rules: list[str],
    include_adblock: bool,
    with_groups: bool,
    title_label: str,
) -> str:
    sections = split_sections(upstream_text)
    header = [
        "# ============================================================",
        f"# shadowrocket-rules-auto (v4) — {title_label}",
        "# Generated automatically by GitHub Actions (Do NOT edit manually)",
        "# Policy: LAN/SteamCN/MicrosoftCN/CN + GEOIP,CN -> DIRECT | Overseas + Unknown -> PROXY",
        "# DNS: Ultra-low-latency (Ali/Tencent UDP+DoH for CN/nodes, pure-IP #proxy DoH for remote/fallback)",
        "# AdBlock: Ultra-lean domestic + foreign pure-ad RULE-SET (AWAvenue Only.Ads + Core, 0 checkout/CDN disruption)",
        "# Apple policy: ALL Apple servers (App Store downloads, iCloud, Apple ID, TV+, Intelligence) -> PROXY by default",
        "# ============================================================",
    ]

    result_lines: list[str] = list(header)
    for sec_name, sec_lines in sections:
        if sec_name == "__HEADER__":
            continue
        result_lines.append(f"[{sec_name}]")
        low = sec_name.lower()

        if low == "general":
            result_lines.extend(patch_general_section(sec_lines))
        elif low == "host":
            result_lines.extend(patch_host_section(sec_lines))
        elif low == "rule":
            result_lines.extend(
                build_rule_section(
                    available_files=available_files,
                    custom_rules=custom_rules,
                    include_adblock=include_adblock,
                    with_groups=with_groups,
                    upstream_rule_lines=sec_lines,
                    url_to_local=url_to_local,
                )
            )
        elif low == "proxy group":
            if with_groups:
                result_lines.extend(enhance_proxy_group_section(sec_lines))
            else:
                result_lines.append("# No proxy groups in this edition.")
        elif low in ("url rewrite", "mitm"):
            result_lines.append("# Kept empty by default (no HTTPS decryption required).")
        else:
            result_lines.extend(sec_lines)

    return "\n".join(result_lines).rstrip() + "\n"


def generate_qrcodes(files: list[str]) -> None:
    try:
        import qrcode  # type: ignore
    except ImportError:
        print("[WARN] qrcode package not installed; skipping QR PNG generation.")
        return
    QR_DIR.mkdir(parents=True, exist_ok=True)
    for fname in files:
        url = f"{REPO_RAW_BASE}/{fname}"
        img = qrcode.make(url)
        img.save(QR_DIR / f"{fname.replace('.conf', '')}.png")
    print(f"[OK] Generated {len(files)} QR codes in qrcodes/")


def main() -> None:
    TMP_DIR.mkdir(parents=True, exist_ok=True)
    print("Fetching upstream Shadowrocket configs (with anti-poison & cache fallback)...")
    lazy_text, lazy_fallback = fetch_upstream_config(
        UPSTREAM_LAZY,
        "lazy.conf",
        ROOT / "lazy-dns.conf",
        require_groups=False,
    )
    lazy_group_text, lazy_group_fallback = fetch_upstream_config(
        UPSTREAM_LAZY_GROUP,
        "lazy_group.conf",
        ROOT / "lazy-dns-group.conf",
        require_groups=True,
    )

    print("Mirroring & sanitizing all upstream RULE-SET files...")
    url_to_local, mirror_stats = mirror_rulesets(lazy_text, lazy_group_text)
    print(f"[OK] Mirrored {len(url_to_local)} RULE-SET files.")

    print("Building MicrosoftCN.list domestic offload ruleset...")
    n_ms_cn = build_microsoft_cn()
    print(f"[OK] MicrosoftCN.list: {n_ms_cn} rules.")

    mirrored_paths = (
        [RULES_DIR / fn for fn in mirror_stats]
        + [RULES_DIR / "AppleOverseas.list", RULES_DIR / "MicrosoftCN.list"]
    )
    print("Compiling daily direct & proxy supplements...")
    n_dir, n_prx = build_supplements(ROOT / "v2fly-data" / "data", mirrored_paths)
    print(f"[OK] Supplements compiled: direct={n_dir}, proxy={n_prx}")

    # Deduplicate Global.list against earlier rulesets to reduce Shadowrocket iOS NE memory usage
    earlier_before_global = [
        RULES_DIR / fn
        for fn in (
            "Lan.list", "SteamCN.list", "MicrosoftCN.list", "AppleOverseas.list",
            *[x[0] for x in OVERSEAS_DEDICATED_RULESETS],
            *[x[0] for x in DOMESTIC_ECOSYSTEM_RULESETS],
            "Google.list", "Microsoft.list", "Game.list",
        )
        if (RULES_DIR / fn).is_file()
    ]
    global_deduped = dedupe_global_list(earlier_before_global)
    print(f"[OK] Deduplicated Global.list: removed {global_deduped} redundant entries.")

    # Re-count Global.list rules after dedup for accurate manifest metrics
    if "Global.list" in mirror_stats:
        g_rules = sum(
            1
            for l in (RULES_DIR / "Global.list").read_text(encoding="utf-8").splitlines()
            if l.strip() and not l.strip().startswith("#") and not l.strip().startswith(";")
        )
        mirror_stats["Global.list"]["rules"] = g_rules

    prev_manifest = ROOT / "manifest.json"
    if prev_manifest.is_file():
        (TMP_DIR / "prev_manifest.json").write_text(
            prev_manifest.read_text(encoding="utf-8"),
            encoding="utf-8",
        )

    custom_rules = load_custom_rules()
    print(f"[OK] Loaded {len(custom_rules)} custom rules.")

    ad_kept, protected_dropped = build_strict_adblock_ruleset(custom_rules)
    print(f"[OK] AdBlockStrict.list: {ad_kept} pure-ad rules kept, {protected_dropped} protected business rules stripped.")

    available_files = {p.name for p in RULES_DIR.glob("*.list")}

    outputs = [
        ("lazy-dns.conf", lazy_text, False, False, "无策略组 · 极限低延迟基础版"),
        ("lazy-dns-ad.conf", lazy_text, True, False, "无策略组 · 国内外精准去广告版（零下单/图片误杀）"),
        ("lazy-dns-group.conf", lazy_group_text, False, True, "含策略组 · 极限低延迟基础版（双苹果账号）"),
        ("lazy-dns-group-ad.conf", lazy_group_text, True, True, "含策略组 · 国内外精准去广告版（双苹果账号主力）"),
    ]
    for fname, up_txt, inc_ad, with_grp, label in outputs:
        rendered = build_config(
            upstream_text=up_txt,
            url_to_local=url_to_local,
            available_files=available_files,
            custom_rules=custom_rules,
            include_adblock=inc_ad,
            with_groups=with_grp,
            title_label=label,
        )
        (ROOT / fname).write_text(rendered, encoding="utf-8")
        print(f"[OK] Wrote {fname} ({len(rendered.splitlines())} lines, {len(rendered.encode('utf-8')) / 1024:.1f}KB)")

    generate_qrcodes([o[0] for o in outputs])

    core_counts = {
        key: mirror_stats[f"{key}.list"]["rules"]
        for key in ("China", "Global", "Apple", "AI")
        if f"{key}.list" in mirror_stats
    }

    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    prev_data = {}
    if (TMP_DIR / "prev_manifest.json").is_file():
        try:
            prev_data = json.loads((TMP_DIR / "prev_manifest.json").read_text(encoding="utf-8"))
        except Exception:
            prev_data = {}

    any_upstream_fallback = lazy_fallback or lazy_group_fallback
    if any_upstream_fallback:
        fallback_streak = int(prev_data.get("upstream_fallback_streak", 0)) + 1
        last_ok_utc = prev_data.get("upstream_last_ok_utc") or prev_data.get("built_at_utc") or "unknown"
    else:
        fallback_streak = 0
        last_ok_utc = now_utc

    mirrored_fallback_count = sum(1 for v in mirror_stats.values() if v.get("reused_local_mirror"))

    manifest = {
        "schema_version": 4,
        "built_at_utc": now_utc,
        "adblock_scope": "domestic-and-foreign-strict-pure-ads",
        "upstream_lazy_status": "fallback" if lazy_fallback else "ok",
        "upstream_lazy_group_status": "fallback" if lazy_group_fallback else "ok",
        "upstream_last_ok_utc": last_ok_utc,
        "upstream_fallback_streak": fallback_streak,
        "mirrored_fallback_count": mirrored_fallback_count,
        "mirrored_rulesets": len(mirror_stats),
        "core_ruleset_counts": core_counts,
        "microsoft_cn_rules": n_ms_cn,
        "global_deduped": global_deduped,
        "supplement_direct": n_dir,
        "supplement_proxy": n_prx,
        "adblock_rules": ad_kept,
        "protected_business_stripped": protected_dropped,
        "custom_rules": len(custom_rules),
        "outputs": [o[0] for o in outputs],
    }
    (ROOT / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    print("[DONE] Build v4 completed successfully.")


if __name__ == "__main__":
    main()
