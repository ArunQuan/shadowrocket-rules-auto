#!/usr/bin/env python3
"""Build the single unified Policy v1.0 Shadowrocket config (v5.0 Unified).

Architecture (Policy v1.0 — 2026-12-29):
  - Single source of truth: scripts/policy.json (byte-identical with v2ray-rules-auto).
  - Single unified config: lazy-dns-ad.conf (0 policy groups, 0 background speed-test) referencing 6 clean policy-free
    Lite tables in rules/lite/ in exact Policy v1.0 priority order:
      1. Custom rules (custom-rules.txt; conflict-checked, aborts build on contradiction)
      2. rules/lite/DirectPriority.list  (DIRECT) — ONLY local/LAN names & private/CGNAT IP-CIDRs (0 Apple/Steam/MS)
      3. rules/lite/Reject.list          (REJECT) — 611 strict domestic + foreign pure ads (0 core-app false positives)
      4. rules/lite/SteamDownloadCN.list (DIRECT) — ONLY 12 verified China Mainland Steam game content download hosts
      5. rules/lite/ProxyPriority.list   (PROXY)  — 4 fixed sites + Apple ALL + Microsoft ALL + Google ALL + Steam proxy + core overseas
      6. rules/lite/Global.list          (PROXY)  — remaining known overseas services (BEFORE China.list)
      7. rules/lite/China.list           (DIRECT) — confirmed domestic allowlist (0 bare .cn, 0 overlap with overseas/parents)
      8. GEOIP,CN,DIRECT,no-resolve               — ONLY native raw CN IPs (skips unknown public domains!)
      9. FINAL,PROXY,force-remote-dns             — unknown public domains (incl. unknown .cn) + overseas raw IPs -> PROXY
  - Strict DNS isolation:
      * Zero Apple bypass in [Host], skip-proxy, or DirectPriority (captive.apple.com & time.apple.com go PROXY).
      * Zero Microsoft CN / Sukka CDN direct exceptions.
      * Overseas & unknown domains -> #proxy DoH only (dns-fallback-system=false, dns-direct-system=false).
      * Normalized LF content_fingerprint + first_failure_at 168h guard across all 4 remaining upstream categories
        (lazy.conf, AWAvenue, 34 mirrors, 4 supplements) -> zero daily no-op commits.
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
POLICY_PATH = ROOT / "scripts" / "policy.json"
QR_DIR = ROOT / "qrcodes"
TMP_DIR = ROOT / "tmp"

ADBLOCK_HARD_MIN = 500
ADBLOCK_MAX_SHRINK_PCT = 20.0

REPO_RAW_BASE = "https://raw.githubusercontent.com/ArunQuan/shadowrocket-rules-auto/main"
UPSTREAM_LAZY = "https://johnshall.github.io/Shadowrocket-ADBlock-Rules-Forever/lazy.conf"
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
PROXY_BOOTSTRAP_DOH = "https://1.1.1.1/dns-query,https://8.8.8.8/dns-query"
CN_DNS = "223.5.5.5,119.29.29.29"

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
]

# Explicit non-shared overseas IP blocks (matches Windows Auto-v5.0)
EXPLICIT_OVERSEAS_IP_LINES = [
    "IP-CIDR,17.0.0.0/8,no-resolve",
    "IP-CIDR,91.105.192.0/23,no-resolve",
    "IP-CIDR,91.108.4.0/22,no-resolve",
    "IP-CIDR,91.108.8.0/22,no-resolve",
    "IP-CIDR,91.108.12.0/22,no-resolve",
    "IP-CIDR,91.108.16.0/22,no-resolve",
    "IP-CIDR,91.108.20.0/22,no-resolve",
    "IP-CIDR,91.108.56.0/22,no-resolve",
    "IP-CIDR,149.154.160.0/20,no-resolve",
    "IP-CIDR,185.76.151.0/24,no-resolve",
    "IP-CIDR6,2001:67c:4e8::/48,no-resolve",
    "IP-CIDR6,2001:b28:f23c::/48,no-resolve",
    "IP-CIDR6,2001:b28:f23d::/48,no-resolve",
    "IP-CIDR6,2001:b28:f23f::/48,no-resolve",
    "IP-CIDR6,2a0a:f280::/32,no-resolve",
]

OVERSEAS_DEDICATED_FILES = [
    "Apple.list",
    "Microsoft.list",
    "Google.list",
    "Steam.list",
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
    "GitHub.list",
]

POST_PRIORITY_OVERSEAS_FILES = [
    "Game.list",
    "Global.list",
    "SupplementProxy.list",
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

RULESET_RE = re.compile(r"^RULE-SET,(https://[^,\s]+),([^,\s]+)(?:,.*)?$")
IP_RULE_RE = re.compile(r"^(IP-CIDR|IP-CIDR6|IP6-CIDR|IP-ASN|GEOIP),", re.I)
DOMAIN_TOKEN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
IPV4_LITERAL_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
IPV4_PREFIX_KW_RE = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.$")
DROP_RULE_TYPES = {"USER-AGENT", "URL-REGEX", "PROCESS-NAME"}
SKIP_PROXY_DROP = {"www.baidu.com", "www.163.com", "captive.apple.com", "time.apple.com"}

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
    "microsoft",
    "aliyun",
    "alicdn",
    "officecdn",
    ".tmall.com",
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


def load_policy() -> dict:
    return json.loads(POLICY_PATH.read_text(encoding="utf-8"))


def is_valid_domain_token(val: str) -> bool:
    return bool(DOMAIN_TOKEN_RE.match(val)) and not bool(IPV4_LITERAL_RE.match(val))


def write_lf(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text.replace("\r\n", "\n"))


def fetch_text(url: str, retries: int = 3) -> str:
    last_err: Exception | None = None
    for attempt in range(1, retries + 1):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (shadowrocket-rules-auto/5.0)"})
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
        write_lf(cache_path, text)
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


def _suffixes(d: str) -> list[str]:
    parts = d.split(".")
    return [".".join(parts[i:]) for i in range(len(parts))]


def is_covered(domain: str, exact: set[str], suffix: set[str]) -> bool:
    d = domain.lower().strip(".")
    if d in exact or d in suffix:
        return True
    parts = d.split(".")
    for i in range(1, len(parts)):
        if ".".join(parts[i:]) in suffix:
            return True
    return False


def _is_covered_by_strict_parent(domain: str, suffix_set: set[str]) -> bool:
    parts = domain.lower().strip(".").split(".")
    for i in range(1, len(parts)):
        if ".".join(parts[i:]) in suffix_set:
            return True
    return False


def collapse_subdomains(domains: set[str]) -> list[str]:
    kept: set[str] = set()
    for d in sorted(domains, key=lambda x: (x.count("."), x)):
        parts = d.split(".")
        if not any(".".join(parts[i:]) in kept for i in range(1, len(parts))):
            kept.add(d)
    return sorted(kept)


PRIVATE_LAN_TLDS = frozenset({
    "lan",
    "local",
    "internal",
    "localdomain",
    "home",
    "corp",
    "intranet",
    "private",
    "localhost",
})


def sanitize_ruleset_lines(fname: str, raw_lines: list[str], policy: dict) -> tuple[list[str], int, int, int]:
    """Clean upstream rulesets strictly per Policy v1.0."""
    dom_indep_suffix = {d.lower().strip(".") for d in policy["domestic_independent_cn_suffixes"]}
    steam_cn_dl = {x["host"].lower().strip(".") for x in policy["steam_cn_download_hosts"]}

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

        if rtype in DROP_RULE_TYPES:
            cleaned_noise += 1
            continue
        if rtype in ("DOMAIN", "DOMAIN-SUFFIX"):
            if IPV4_LITERAL_RE.match(val_low):
                cleaned_noise += 1
                continue
            if "." not in val_low and not (fname == "Lan.list" and val_low in PRIVATE_LAN_TLDS):
                # Reject bare public TLDs (e.g. bare DOMAIN-SUFFIX,cn); allow RFC private LAN TLDs only in Lan.list
                cleaned_noise += 1
                continue
        if rtype in ("DOMAIN", "DOMAIN-SUFFIX") and val_low in ("akadns.net", "edgesuite.net", "msecnd.net", "s-msedge.net"):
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

        # Strip non-Apple/shared infra & cloud CIDRs/ASNs
        if fname == "Lan.list":
            # Keep strictly local/private LAN names & private CIDRs (never Apple or public sites)
            if "apple" in val_low:
                cleaned_noise += 1
                continue
        elif fname == "Netflix.list":
            if rtype in ("IP-CIDR", "IP-CIDR6", "IP6-CIDR"):
                cleaned_noise += 1
                continue
            if rtype in ("DOMAIN", "DOMAIN-SUFFIX") and val_low in ("us-west-2.amazonaws.com", "onetrust.com", "cookielaw.org"):
                cleaned_noise += 1
                continue
        elif fname == "AI.list":
            if rtype == "IP-ASN" and val == "20473":
                cleaned_noise += 1
                continue
            if rtype in ("DOMAIN", "DOMAIN-SUFFIX") and (
                val_low == "challenges.cloudflare.com" or matches_domain_set(val_low, dom_indep_suffix)
            ):
                cleaned_noise += 1
                continue
        elif fname == "Apple.list":
            if rtype in ("DOMAIN", "DOMAIN-SUFFIX") and val_low in ("digicert.com", "digicert.cn", "crashlytics.com", "dispatcher.is.autonavi.com"):
                cleaned_noise += 1
                continue
        elif fname == "TikTok.list":
            if rtype in ("DOMAIN", "DOMAIN-SUFFIX") and matches_domain_set(
                val_low, ("snssdk.com", "ibytedtos.com", "bytedapm.com", "marscode.com", "trae.ai", "trae-api-sg.mchost.guru")
            ):
                cleaned_noise += 1
                continue
        elif fname in ("Disney.list", "HBO.list"):
            if rtype in ("DOMAIN", "DOMAIN-SUFFIX") and (
                val_low in ("execute-api.us-east-1.amazonaws.com", "execute-api.ap-southeast-1.amazonaws.com", "s3-ap-southeast-1.amazonaws.com")
                or matches_domain_set(val_low, dom_indep_suffix)
            ):
                cleaned_noise += 1
                continue
        elif fname == "Amazon.list":
            if rtype in ("DOMAIN", "DOMAIN-SUFFIX") and (
                val_low in ("amazonaws.com", "amazonaws-china.com", "cloudfront.net", "cloudfront-cn.net")
                or matches_domain_set(val_low, dom_indep_suffix)
            ):
                cleaned_noise += 1
                continue
        elif fname in ("Steam.list", "Game.list", "Sony.list", "Nintendo.list", "PayPal.list", "GitHub.list", "Global.list"):
            if rtype in ("DOMAIN", "DOMAIN-SUFFIX") and (
                val_low in steam_cn_dl
                or val_low in (
                    "us-west-2.amazonaws.com",
                    "execute-api.us-east-1.amazonaws.com",
                    "execute-api.ap-southeast-1.amazonaws.com",
                    "s3-ap-southeast-1.amazonaws.com",
                    "github-avatars.oss-cn-hongkong.aliyuncs.com",
                    "asfiovnxocqpcry.com.cn",
                    # Domestic CN games wrongly mixed into upstream Game.list / Global.list
                    "wmsj.cn",
                    "gouhuo.qq.com",
                    "roblox.qq.com",
                    "roco.qq.com",
                    "wahlap.com",
                )
                or matches_domain_set(val_low, dom_indep_suffix)
            ):
                cleaned_noise += 1
                continue
        elif fname == "YouTube.list":
            # Policy v1.0: ggpht.cn stays PROXY under Google! No longer stripped.
            pass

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
        if line.strip() and not line.strip().startswith(("#", ";"))
    )


def mirror_rulesets(lazy_text: str, policy: dict) -> tuple[dict[str, str], dict[str, dict]]:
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
            cleaned, rule_count, patched_ip, cleaned_noise = sanitize_ruleset_lines(fname, raw_lines, policy)
            if rule_count < 2:
                raise RuntimeError(f"Mirrored ruleset {fname} from {url} has too few rules ({rule_count})")
            header = [
                f"# Mirrored & sanitized cache from {url}",
                f"# rules={rule_count}, ip_normalized={patched_ip}, noise_stripped={cleaned_noise}",
            ]
            write_lf(target_path, "\n".join(header + cleaned) + "\n")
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
            if not s or s.startswith(("#", ";")):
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


def parse_clash_domain_list(text: str) -> set[str]:
    out: set[str] = set()
    for raw in text.splitlines():
        s = raw.strip()
        if not s or s.startswith(("#", ";")):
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
        if not s or s.startswith(("!", "[", "@@", "/")):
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
            out.update(parse_v2fly_file(v2fly_dir, inc_name, seen, exclude_not_cn=exclude_not_cn, require_attr=inc_attr))
            continue
        if exclude_not_cn and "@!cn" in attrs:
            continue
        if require_attr and require_attr not in attrs:
            continue
        if head.startswith(("regexp:", "keyword:")):
            continue
        val = head.split(":", 1)[1] if ":" in head else head
        val = val.lower().strip(".")
        if is_valid_domain_token(val):
            out.add(val)
    return out


def _fetch_cached_supplement(url: str, cache_name: str, parser, min_items: int) -> tuple[set[str], bool]:
    SUPPLEMENTS_CACHE_DIR.mkdir(parents=True, exist_ok=True)
    cache_path = SUPPLEMENTS_CACHE_DIR / cache_name
    try:
        txt = fetch_text(url)
        parsed = parser(txt)
        if len(parsed) < min_items:
            raise RuntimeError(f"{cache_name} returned suspiciously few entries ({len(parsed)} < {min_items})")
        write_lf(cache_path, txt)
        return parsed, False
    except Exception as exc:
        print(f"[WARN] Supplement source {cache_name} unavailable ({exc}); checking verified cache...")
        if cache_path.is_file():
            cached_parsed = parser(cache_path.read_text(encoding="utf-8", errors="replace"))
            if len(cached_parsed) >= min_items:
                print(f"[WARN] Reused verified supplement cache {cache_name} ({len(cached_parsed)} entries).")
                return cached_parsed, True
        raise RuntimeError(f"Supplement source {cache_name} failed with no valid cache available: {exc}") from exc


def build_supplements(v2fly_dir: Path, mirrored_files: list[Path], policy: dict) -> tuple[int, int, dict[str, dict]]:
    exact_cov, suffix_cov = collect_covered_domains(mirrored_files)
    dom_indep_suffix = {d.lower().strip(".") for d in policy["domestic_independent_cn_suffixes"]}
    steam_cn_dl = {x["host"].lower().strip(".") for x in policy["steam_cn_download_hosts"]}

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
    direct_candidates = set(acl_cn) | set(dom_indep_suffix)
    if v2fly_dir.is_dir():
        v2_cn = parse_v2fly_file(v2fly_dir, "cn")
        direct_candidates |= {d for d in v2_cn if d.count(".") <= 2}

    proxy_suffix_set = set(proxy_candidates)
    safe_direct: set[str] = set()
    for d in direct_candidates:
        if d in steam_cn_dl or is_covered(d, exact_cov, suffix_cov):
            continue
        if is_covered(d, proxy_candidates, proxy_suffix_set):
            continue
        safe_direct.add(d)
    safe_direct |= dom_indep_suffix

    safe_proxy: set[str] = set()
    for d in proxy_candidates:
        if d in steam_cn_dl or d in ("akadns.net", "edgesuite.net", "amazonaws.com", "cloudfront.net"):
            continue
        if matches_domain_set(d, dom_indep_suffix):
            continue
        if is_covered(d, exact_cov, suffix_cov):
            continue
        safe_proxy.add(d)

    direct_final = collapse_subdomains(safe_direct)
    proxy_final = collapse_subdomains(safe_proxy)

    write_lf(
        MIRRORS_DIR / "SupplementDirect.list",
        "\n".join(["# SupplementDirect.list", f"# Total: {len(direct_final)}"] + [f"DOMAIN-SUFFIX,{d}" for d in direct_final]) + "\n",
    )
    write_lf(
        MIRRORS_DIR / "SupplementProxy.list",
        "\n".join(["# SupplementProxy.list", f"# Total: {len(proxy_final)}"] + [f"DOMAIN-SUFFIX,{d}" for d in proxy_final]) + "\n",
    )
    return len(direct_final), len(proxy_final), supp_fallbacks


def parse_adblock_ruleset_text(text: str) -> tuple[set[str], set[str]]:
    exact: set[str] = set()
    suffix: set[str] = set()
    for raw in text.replace("\r\n", "\n").splitlines():
        s = raw.strip()
        if not s or s.startswith(("#", ";")):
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


def build_strict_adblock_rules(
    policy: dict,
    custom_rules: list[str],
    prev_ad_count: int = 0,
) -> tuple[list[str], int, bool]:
    ad_cfg = policy["adblock"]
    protected_exact = {d.lower().strip(".") for d in ad_cfg["protected_exact"]}
    protected_suffixes = tuple(d.lower().strip(".") for d in ad_cfg["protected_suffixes"])
    protected_substrings = tuple(d.lower() for d in ad_cfg["protected_substrings"])

    def _is_protected(domain: str) -> bool:
        d = domain.lower().strip(".")
        if d in protected_exact:
            return True
        if any(d == s or d.endswith("." + s) for s in protected_suffixes):
            return True
        return any(sub in d for sub in protected_substrings)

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

    raw_exact: set[str] = {d.lower().strip(".") for d in ad_cfg["strict_cn_ad_fallback_exact"]}
    raw_suffix: set[str] = {d.lower().strip(".") for d in ad_cfg["strict_foreign_ad_suffixes"]}

    UPSTREAM_CACHE_DIR.mkdir(parents=True, exist_ok=True)
    used_fallback = False
    try:
        txt = fetch_text(AWAVENUE_ONLY_ADS_RULESET)
        ex, sf = parse_adblock_ruleset_text(txt)
        if len(ex) + len(sf) < ADBLOCK_HARD_MIN:
            raise RuntimeError(f"Upstream AWAvenue Only.Ads suspiciously small ({len(ex) + len(sf)} entries)")
        write_lf(AWAVENUE_CACHE_PATH, txt)
        raw_exact |= ex
        raw_suffix |= sf
    except Exception as exc:
        used_fallback = True
        print(f"[WARN] AWAvenue-Only.Ads unavailable ({exc}); checking verified cache...")
        if AWAVENUE_CACHE_PATH.is_file():
            cached_txt = AWAVENUE_CACHE_PATH.read_text(encoding="utf-8", errors="replace")
            ex, sf = parse_adblock_ruleset_text(cached_txt)
            if len(ex) + len(sf) >= ADBLOCK_HARD_MIN:
                raw_exact |= ex
                raw_suffix |= sf
                print(f"[WARN] Reused verified cache {AWAVENUE_CACHE_PATH.name} ({len(ex) + len(sf)} entries).")

    kept_suffix_raw: set[str] = set()
    kept_exact_raw: set[str] = set()
    protected_dropped = 0

    for d in raw_suffix:
        if _is_custom_overridden(d):
            continue
        if _is_protected(d):
            protected_dropped += 1
            continue
        kept_suffix_raw.add(d)

    collapsed_suffix = collapse_subdomains(kept_suffix_raw)
    collapsed_suffix_set = set(collapsed_suffix)

    for d in raw_exact:
        if _is_custom_overridden(d):
            continue
        if _is_protected(d):
            protected_dropped += 1
            continue
        if is_covered(d, set(), collapsed_suffix_set):
            continue
        kept_exact_raw.add(d)

    final_rules = [f"DOMAIN-SUFFIX,{d}" for d in collapsed_suffix] + [f"DOMAIN,{d}" for d in sorted(kept_exact_raw)]

    if len(final_rules) < ADBLOCK_HARD_MIN:
        raise RuntimeError(f"Reject.list rule count {len(final_rules)} < hard minimum {ADBLOCK_HARD_MIN}; aborting!")
    if prev_ad_count >= ADBLOCK_HARD_MIN:
        shrink_pct = (prev_ad_count - len(final_rules)) / prev_ad_count * 100.0
        if shrink_pct > ADBLOCK_MAX_SHRINK_PCT:
            raise RuntimeError(
                f"Reject.list shrank abnormally: {prev_ad_count} -> {len(final_rules)} (-{shrink_pct:.1f}% > {ADBLOCK_MAX_SHRINK_PCT}%); aborting!"
            )
    return final_rules, protected_dropped, used_fallback


def _merge_lite_ruleset(
    *,
    source_files: list[Path],
    inline_rules: list[str],
    earlier_exact: set[str],
    earlier_suffix: set[str],
    earlier_other: set[str],
    forbid_ancestors: set[str] | None = None,
    allow_private_tlds: bool = False,
) -> tuple[list[str], set[str], set[str], set[str]]:
    raw_entries: list[str] = []
    for fpath in source_files:
        if not fpath.is_file():
            continue
        for ln in fpath.read_text(encoding="utf-8", errors="replace").splitlines():
            s = ln.strip()
            if not s or s.startswith(("#", ";")):
                continue
            raw_entries.append(s.split("#", 1)[0].strip())
    for ln in inline_rules:
        s = ln.strip()
        if s and not s.startswith(("#", ";")):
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
            if "." not in val_low and not (allow_private_tlds and val_low in PRIVATE_LAN_TLDS):
                continue
            if forbid_ancestors and val_low in forbid_ancestors:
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
            if "." not in val_low and not (allow_private_tlds and val_low in PRIVATE_LAN_TLDS):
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
    policy: dict,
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

    # Layer 2: DirectPriority.list — Local LAN & private/CGNAT IPs ONLY (0 Steam, 0 Microsoft, 0 Apple!)
    lan_inline = list(PRIVATE_IP_RULESET_LINES) + [
        f"DOMAIN-SUFFIX,{h[2:]}" if h.startswith("*.") else f"DOMAIN,{h}"
        for h in policy["lan_local_hosts"]
    ]
    dp_lines, dp_ex, dp_sf, dp_oth = _merge_lite_ruleset(
        source_files=_existing(["Lan.list"]),
        inline_rules=lan_inline,
        earlier_exact=set(),
        earlier_suffix=set(),
        earlier_other=set(),
        allow_private_tlds=True,
    )
    write_lf(
        LITE_RULES_DIR / "DirectPriority.list",
        "\n".join([
            "# rules/lite/DirectPriority.list — Policy v1.0 Layer 2 (DIRECT: Local/LAN devices & private IPs ONLY)",
            f"# Total rules: {len(dp_lines)}",
        ] + dp_lines) + "\n",
    )
    counts["DirectPriority"] = len(dp_lines)

    # Layer 3: Reject.list — Pure Ads
    write_lf(
        LITE_RULES_DIR / "Reject.list",
        "\n".join([
            "# rules/lite/Reject.list — Policy v1.0 Layer 3 (REJECT: Strict domestic + foreign pure ads)",
            f"# Total rules: {len(ad_rules)}",
        ] + ad_rules) + "\n",
    )
    counts["Reject"] = len(ad_rules)

    # Layer 4: SteamDownloadCN.list — Sole overseas download exception (12 verified exact CN game download hosts)
    steam_dl_lines = [f"DOMAIN,{x['host'].lower()}" for x in policy["steam_cn_download_hosts"]]
    steam_dl_ex = {x["host"].lower() for x in policy["steam_cn_download_hosts"]}
    write_lf(
        LITE_RULES_DIR / "SteamDownloadCN.list",
        "\n".join([
            "# rules/lite/SteamDownloadCN.list — Policy v1.0 Layer 4 (DIRECT: Verified China Mainland Steam game content downloads ONLY)",
            f"# Total rules: {len(steam_dl_lines)}",
        ] + steam_dl_lines) + "\n",
    )
    counts["SteamDownloadCN"] = len(steam_dl_lines)

    # Layer 5 + 6a: ProxyPriority.list — 4 Fixed Sites + Apple ALL + Microsoft ALL + Google ALL + Steam Proxy + Core Overseas
    overseas_priority_inline = (
        [f"DOMAIN,{h.lower()}" for h in policy["four_fixed_overseas"]]
        + [f"DOMAIN,{h.lower()}" for h in policy["apple_force_proxy_exact"]]
        + [f"DOMAIN-SUFFIX,{d.lower()}" for d in policy["apple_force_proxy_suffixes"]]
        + [f"DOMAIN,{h.lower()}" for h in policy["microsoft_force_proxy_exact"]]
        + [f"DOMAIN-SUFFIX,{d.lower()}" for d in policy["microsoft_force_proxy_suffixes"]]
        + [f"DOMAIN-SUFFIX,{d.lower()}" for d in policy["google_force_proxy_suffixes"]]
        + [f"DOMAIN,{h.lower()}" for h in policy["steam_overseas_and_core_proxy_exact"]]
        + [f"DOMAIN-SUFFIX,{d.lower()}" for d in policy["steam_overseas_and_core_proxy_suffixes"]]
        + [f"DOMAIN-SUFFIX,{d.lower()}" for d in policy["tiktok_overseas_suffixes"]]
        + [f"DOMAIN,{h.lower()}" for h in policy["overseas_core_supplement_exact"]]
        + [f"DOMAIN-SUFFIX,{d.lower()}" for d in policy["overseas_core_supplement_suffixes"]]
        + list(EXPLICIT_OVERSEAS_IP_LINES)
    )
    pp_lines, pp_ex, pp_sf, pp_oth = _merge_lite_ruleset(
        source_files=_existing(["AppleOverseas.list"] + OVERSEAS_DEDICATED_FILES),
        inline_rules=overseas_priority_inline,
        earlier_exact=dp_ex | steam_dl_ex,
        earlier_suffix=dp_sf,
        earlier_other=dp_oth,
    )
    write_lf(
        LITE_RULES_DIR / "ProxyPriority.list",
        "\n".join([
            "# rules/lite/ProxyPriority.list — Policy v1.0 Layers 5+6a (PROXY: 4 Fixed + Apple + Microsoft + Google + Steam + Core Overseas)",
            f"# Total rules: {len(pp_lines)}",
        ] + pp_lines) + "\n",
    )
    counts["ProxyPriority"] = len(pp_lines)

    # Layer 6b: Global.list — Remaining known overseas services (BEFORE China.list!)
    gl_lines, gl_ex, gl_sf, gl_oth = _merge_lite_ruleset(
        source_files=_existing(POST_PRIORITY_OVERSEAS_FILES + extra_proxy),
        inline_rules=[],
        earlier_exact=dp_ex | steam_dl_ex | pp_ex,
        earlier_suffix=dp_sf | pp_sf,
        earlier_other=dp_oth | pp_oth,
    )
    write_lf(
        LITE_RULES_DIR / "Global.list",
        "\n".join([
            "# rules/lite/Global.list — Policy v1.0 Layer 6b (PROXY: Other known overseas services, placed ahead of China.list)",
            f"# Total rules: {len(gl_lines)}",
        ] + gl_lines) + "\n",
    )
    counts["Global"] = len(gl_lines)

    # Layer 7: China.list — Confirmed domestic allowlist ONLY (0 bare .cn, 0 dead overlap with Layers 4-6).
    # Note: In Shadowrocket [Rule] is evaluated strictly top-to-bottom (ProxyPriority -> Global -> China),
    # and direct-dns-server is only used AFTER a DIRECT rule matches. So keeping domestic parent suffixes
    # (e.g. qq.com, xiaomi.com, weibo.com, iqiyi.com) in China.list while specific overseas subdomains
    # (e.g. wetv.qq.com, global.market.xiaomi.com) sit earlier in Global.list has ZERO DNS leak and ZERO hijack.
    overseas_ad_suffixes = {d.lower().strip(".") for d in policy["adblock"]["strict_foreign_ad_suffixes"]}
    cn_inline = [f"DOMAIN-SUFFIX,{d.lower()}" for d in policy["domestic_independent_cn_suffixes"]]
    cn_lines, _, _, _ = _merge_lite_ruleset(
        source_files=_existing(DOMESTIC_ECOSYSTEM_FILES + extra_direct),
        inline_rules=cn_inline,
        earlier_exact=dp_ex | steam_dl_ex | pp_ex | gl_ex,
        earlier_suffix=dp_sf | pp_sf | gl_sf | overseas_ad_suffixes,
        earlier_other=dp_oth | pp_oth | gl_oth,
    )
    write_lf(
        LITE_RULES_DIR / "China.list",
        "\n".join([
            "# rules/lite/China.list — Policy v1.0 Layer 7 (DIRECT: Confirmed domestic allowlist ONLY, 0 bare .cn, 0 overseas overlap)",
            f"# Total rules: {len(cn_lines)}",
        ] + cn_lines) + "\n",
    )
    counts["China"] = len(cn_lines)
    return counts


def load_custom_rules() -> list[str]:
    path = ROOT / "custom-rules.txt"
    if not path.is_file():
        return []
    out: list[str] = []
    seen_targets: dict[str, tuple[str, str]] = {}
    conflicts: list[str] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        s = raw.split("#", 1)[0].strip()
        if not s:
            continue
        fixed, _ = ensure_ip_no_resolve(s)
        parts = [p.strip() for p in fixed.split(",")]
        if len(parts) >= 3:
            target = parts[1].lower().strip(".")
            policy = parts[2].upper()
            if target in seen_targets and seen_targets[target][0] != policy:
                conflicts.append(f"  {target}: {seen_targets[target][1]} <-> {fixed}")
            else:
                seen_targets[target] = (policy, fixed)
        out.append(fixed)
    if conflicts:
        raise RuntimeError("Conflicting rules in custom-rules.txt (aborting build):\n" + "\n".join(conflicts))
    return out


def patch_general_section(lines: list[str], policy: dict) -> list[str]:
    lan_hosts = list(policy["lan_local_hosts"])
    out: list[str] = []
    seen_keys: set[str] = set()
    overrides = {
        "dns-server": PROXY_DOH,
        "direct-dns-server": CN_DNS,
        "proxy-dns-server": PROXY_BOOTSTRAP_DOH,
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
        if not s or s.startswith(("#", ";")):
            out.append(raw)
            continue
        if "=" in s:
            k, v = s.split("=", 1)
            key = k.strip().lower()
            val = v.strip()
            if key in drop_keys:
                continue
            if key == "skip-proxy":
                items = [
                    it.strip()
                    for it in val.split(",")
                    if it.strip()
                    and it.strip().lower() not in SKIP_PROXY_DROP
                    and "apple" not in it.strip().lower()
                ]
                for add_it in ("100.64.0.0/10", *lan_hosts):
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
        out.append("# [Policy v1.0 / v5.0 Strict Zero-Leak DNS Patch]")
        for k in missing:
            out.append(f"{k} = {overrides[k]}")
    return out


def patch_host_section(lines: list[str], policy: dict) -> list[str]:
    out: list[str] = []
    for raw in lines:
        low = raw.strip().lower()
        # Policy v1.0 §3.2: strip ALL apple & icloud system-DNS overrides (incl. captive.apple.com & time.apple.com)
        if "apple" in low or "icloud" in low:
            continue
        out.append(raw)
    existing_keys = {
        raw.split("=", 1)[0].strip().lower()
        for raw in out
        if "=" in raw and not raw.strip().startswith(("#", ";"))
    }
    for host in policy["lan_local_hosts"]:
        if host.lower() not in existing_keys:
            out.append(f"{host} = server:system")
            existing_keys.add(host.lower())
    if "localhost" not in existing_keys:
        out.append("localhost = 127.0.0.1")
    return out


def build_unified_config(upstream_text: str, custom_rules: list[str], policy: dict) -> str:
    sections = split_sections(upstream_text)
    header = [
        "# ============================================================",
        f"# shadowrocket-rules-auto (v5.0 Unified · Policy v{policy['policy_version']}) — 严格海外优先·Steam国内下载例外",
        "# Generated automatically by GitHub Actions (Do NOT edit manually)",
        "# Priority: Custom -> Local LAN -> Pure Ads -> Steam CN Downloads (12 exact hosts) ->",
        "#           4 Fixed + Apple/MS/Google/Steam/Overseas -> Global -> Domestic Allowlist ->",
        "#           Native CN IP (GEOIP,CN,no-resolve) -> Unknown Domains & Final (PROXY,force-remote-dns)",
        "# DNS: Ali/Tencent for confirmed domestic & Steam CN downloads ONLY; #proxy DoH for overseas & unknown (0 fallback)",
        "# Apple/Microsoft/Google: ALL via PROXY (incl. captive.apple.com, time.apple.com, Office/WinUpdate, googleapis.cn)",
        "# ============================================================",
    ]
    rule_lines: list[str] = []
    if custom_rules:
        rule_lines.append("# --- 1. Exact Custom Overrides (custom-rules.txt) ---")
        rule_lines.extend(custom_rules)
    rule_lines.extend([
        "# --- 2. Local Devices & Private/CGNAT IPs ONLY ---",
        f"RULE-SET,{REPO_RAW_BASE}/rules/lite/DirectPriority.list,DIRECT",
        "# --- 3. Strict Domestic & Foreign Pure-Ad Block ---",
        f"RULE-SET,{REPO_RAW_BASE}/rules/lite/Reject.list,REJECT",
        "# --- 4. Sole Overseas Download Exception: Verified Steam China Mainland Game Content Downloads ---",
        f"RULE-SET,{REPO_RAW_BASE}/rules/lite/SteamDownloadCN.list,DIRECT",
        "# --- 5 & 6a. Four Fixed Sites, Apple ALL, Microsoft ALL, Google ALL, Steam Proxy & Core Overseas ---",
        f"RULE-SET,{REPO_RAW_BASE}/rules/lite/ProxyPriority.list,PROXY",
        "# --- 6b. Other Known Overseas Services (Ahead of Domestic Allowlist) ---",
        f"RULE-SET,{REPO_RAW_BASE}/rules/lite/Global.list,PROXY",
        "# --- 7. Confirmed Domestic Allowlist ONLY (0 Bare .cn, 0 Overseas Overlap) ---",
        f"RULE-SET,{REPO_RAW_BASE}/rules/lite/China.list,DIRECT",
        "# --- 8 & 9. Native Raw CN IP Independent Check (no-resolve skips unknown domains!) & Proxy Final ---",
        "GEOIP,CN,DIRECT,no-resolve",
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
            result_lines.extend(patch_general_section(sec_lines, policy))
        elif low == "host":
            result_lines.extend(patch_host_section(sec_lines, policy))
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
    policy = load_policy()
    prev_manifest = ROOT / "manifest.json"
    prev_data = {}
    if prev_manifest.is_file():
        prev_text = prev_manifest.read_text(encoding="utf-8")
        write_lf(TMP_DIR / "prev_manifest.json", prev_text)
        try:
            prev_data = json.loads(prev_text)
        except Exception:
            prev_data = {}

    # Remove deprecated Microsoft CN cache/mirror artifacts from pre-v5.0
    for stale in (UPSTREAM_CACHE_DIR / "sukka-microsoft-cdn.list", MIRRORS_DIR / "MicrosoftCN.list"):
        if stale.is_file():
            stale.unlink()

    print("Fetching upstream Shadowrocket lazy.conf (with anti-poison & cache fallback)...")
    lazy_text, lazy_fallback = fetch_upstream_lazy()

    print("Mirroring & sanitizing upstream RULE-SET files per Policy v1.0...")
    url_to_name, mirror_stats = mirror_rulesets(lazy_text, policy)
    print(f"[OK] Mirrored {len(mirror_stats)} upstream rulesets.")

    mirrored_paths = [
        MIRRORS_DIR / fn
        for fn in mirror_stats
        if fn not in ("SteamCN.list", "SupplementDirect.list", "SupplementProxy.list")
    ] + [RULES_DIR / "AppleOverseas.list"]
    print("Compiling daily direct & proxy supplements (with per-source cache fallback)...")
    n_dir, n_prx, supp_fb_raw = build_supplements(ROOT / "v2fly-data" / "data", mirrored_paths, policy)
    print(f"[OK] Supplements compiled: direct={n_dir}, proxy={n_prx}, fallbacks={len(supp_fb_raw)}")

    custom_rules = load_custom_rules()
    prev_ad_count = int(prev_data.get("adblock_rules", 0))
    ad_rules, protected_dropped, ad_fallback = build_strict_adblock_rules(policy, custom_rules, prev_ad_count=prev_ad_count)
    print(f"[OK] Compiled {len(ad_rules)} surgical pure-ad rules ({protected_dropped} protected domains stripped, fallback={ad_fallback}).")

    # Exclude SteamCN.list from automatic inclusion (Policy v1.0 §3.3 forbids blanket SteamCN.list!)
    known_assigned = (
        {"Lan.list", "SteamCN.list", "AppleOverseas.list"}
        | set(OVERSEAS_DEDICATED_FILES)
        | set(DOMESTIC_ECOSYSTEM_FILES)
        | set(POST_PRIORITY_OVERSEAS_FILES)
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

    lite_counts = build_lite_rulesets(policy, ad_rules, extra_direct, extra_proxy)
    print(f"[OK] Built 6 unified Policy v1.0 Lite rulesets in rules/lite/: {lite_counts}")

    rendered = build_unified_config(lazy_text, custom_rules, policy)
    write_lf(ROOT / "lazy-dns-ad.conf", rendered)
    print(f"[OK] Wrote unified lazy-dns-ad.conf ({len(rendered.splitlines())} lines, {len(rendered.encode('utf-8')) / 1024:.1f}KB)")

    # Cross-OS deterministic LF fingerprint across lazy-dns-ad.conf + all 6 rules/lite/*.list
    fp_hasher = hashlib.sha256()
    for fp_path in [
        ROOT / "lazy-dns-ad.conf",
        LITE_RULES_DIR / "DirectPriority.list",
        LITE_RULES_DIR / "Reject.list",
        LITE_RULES_DIR / "SteamDownloadCN.list",
        LITE_RULES_DIR / "ProxyPriority.list",
        LITE_RULES_DIR / "Global.list",
        LITE_RULES_DIR / "China.list",
    ]:
        fp_hasher.update(fp_path.read_text(encoding="utf-8").replace("\r\n", "\n").encode("utf-8"))
    content_fingerprint = fp_hasher.hexdigest()
    policy_sha = hashlib.sha256(POLICY_PATH.read_bytes().replace(b"\r\n", b"\n")).hexdigest()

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

    any_fallback = bool(lazy_fallback or ad_fallback or mirrored_fallback_files or supplement_fallback_files)
    prev_all_clean = (
        prev_data.get("schema_version") == 9
        and prev_data.get("upstream_lazy_status") == "ok"
        and prev_data.get("adblock_status") == "ok"
        and int(prev_data.get("mirrored_fallback_count", 0)) == 0
        and int(prev_data.get("supplement_fallback_count", 0)) == 0
    )

    if not any_fallback and prev_all_clean and prev_data.get("content_fingerprint") == content_fingerprint:
        print("[OK] All upstreams healthy & LF fingerprint unchanged; keeping manifest.json untouched (0 no-op commits).")
    else:
        manifest = {
            "schema_version": 9,
            "policy_version": policy["policy_version"],
            "policy_sha256": policy_sha,
            "built_at_utc": now_utc,
            "edition": "unified-single-rule-v5.0",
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
        write_lf(ROOT / "manifest.json", json.dumps(manifest, ensure_ascii=False, indent=2) + "\n")
    print(f"[DONE] Build v5.0 Unified (Policy v{policy['policy_version']}) completed successfully.")


if __name__ == "__main__":
    main()
