#!/usr/bin/env python3
"""Build 4 self-hosted, DNS-leak-proof Shadowrocket configs from authoritative upstreams.

Outputs:
  - lazy-dns.conf          (no proxy-group, base)
  - lazy-dns-ad.conf       (no proxy-group, with embedded MITM-free adblock)
  - lazy-dns-group.conf    (with proxy-group, base)
  - lazy-dns-group-ad.conf (with proxy-group, with embedded MITM-free adblock)
  - rules/*.list           (mirrored upstream RULE-SETs with guaranteed no-resolve on all IP rules)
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
QR_DIR = ROOT / "qrcodes"
TMP_DIR = ROOT / "tmp"

REPO_RAW_BASE = "https://raw.githubusercontent.com/ArunQuan/shadowrocket-rules-auto/main"

UPSTREAM_LAZY = "https://johnshall.github.io/Shadowrocket-ADBlock-Rules-Forever/lazy.conf"
UPSTREAM_LAZY_GROUP = "https://johnshall.github.io/Shadowrocket-ADBlock-Rules-Forever/lazy_group.conf"
UPSTREAM_AD_ONLY = "https://johnshall.github.io/Shadowrocket-ADBlock-Rules-Forever/sr_ad_only.conf"

ACL4SSR_CHINA_DOMAIN = "https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/ChinaDomain.list"
ACL4SSR_PROXY_LITE = "https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/ProxyLite.list"
ACL4SSR_GFW = "https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/ProxyGFWlist.list"
GFWLIST_URL = "https://raw.githubusercontent.com/gfwlist/gfwlist/master/gfwlist.txt"

PROXY_DOH = "https://cloudflare-dns.com/dns-query#proxy,https://dns.google/dns-query#proxy"
CN_DOH = "https://dns.alidns.com/dns-query,https://doh.pub/dns-query"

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

RULESET_RE = re.compile(r"^RULE-SET,(https://[^,\s]+),([^,\s]+)(?:,.*)?$")
IP_RULE_RE = re.compile(r"^(IP-CIDR|IP-CIDR6|IP6-CIDR|IP-ASN|GEOIP),", re.I)
DOMAIN_TOKEN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")


def fetch_text(url: str, retries: int = 3) -> str:
    last_err: Exception | None = None
    for attempt in range(1, retries + 1):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (shadowrocket-rules-auto)"})
            with urllib.request.urlopen(req, timeout=30) as resp:
                data = resp.read().decode("utf-8", errors="replace")
            if "<html" in data[:300].lower() or "<!doctype html" in data[:300].lower():
                raise RuntimeError(f"Unexpected HTML error response from {url}")
            return data
        except Exception as exc:
            last_err = exc
            if attempt < retries:
                time.sleep(2 * attempt)
    raise RuntimeError(f"Failed to fetch {url}: {last_err}")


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
    """Ensure every IP-based rule line carries an explicit ,no-resolve option."""
    stripped = line.strip()
    if not stripped or stripped.startswith("#") or stripped.startswith(";"):
        return line, False
    if not IP_RULE_RE.match(stripped):
        return line, False
    # Strip inline comment if present before checking parameters
    code_part = stripped.split("#", 1)[0].strip()
    parts = [p.strip() for p in code_part.split(",")]
    if any(p.lower() == "no-resolve" for p in parts[2:]):
        return code_part, False
    return f"{code_part},no-resolve", True


def mirror_rulesets(lazy_text: str, lazy_group_text: str) -> tuple[dict[str, str], dict[str, dict]]:
    """Download all upstream RULE-SET files, enforce no-resolve, and save locally under rules/."""
    RULES_DIR.mkdir(parents=True, exist_ok=True)
    url_to_local: dict[str, str] = {}
    stats: dict[str, dict] = {}

    ordered_urls: list[str] = []
    for text in (lazy_text, lazy_group_text):
        for raw in text.splitlines():
            m = RULESET_RE.match(raw.strip())
            if m:
                u = m.group(1)
                if u not in ordered_urls:
                    ordered_urls.append(u)

    if len(ordered_urls) < 10:
        raise RuntimeError(f"Too few upstream RULE-SET entries parsed: {len(ordered_urls)}")

    used_names: set[str] = {"AppleOverseas.list", "SupplementDirect.list", "SupplementProxy.list"}
    for url in ordered_urls:
        fname = url.rsplit("/", 1)[-1]
        if not fname.endswith(".list"):
            fname = f"{fname}.list"
        if fname in used_names:
            stem = fname[:-5]
            h = hashlib.sha256(url.encode("utf-8")).hexdigest()[:6]
            fname = f"{stem}_{h}.list"
        used_names.add(fname)

        content = fetch_text(url)
        lines = content.replace("\r\n", "\n").replace("\r", "\n").splitlines()
        out_lines = [
            f"# Mirrored from {url}",
            "# Auto-synced daily with guaranteed ,no-resolve on all IP rules.",
        ]
        patched_ip = 0
        rule_count = 0
        for raw in lines:
            fixed, changed = ensure_ip_no_resolve(raw)
            if changed:
                patched_ip += 1
            s = fixed.strip()
            if s and not s.startswith("#") and not s.startswith(";"):
                rule_count += 1
            out_lines.append(fixed)

        if rule_count < 2:
            raise RuntimeError(f"Mirrored ruleset {fname} from {url} has too few rules ({rule_count})")

        (RULES_DIR / fname).write_text("\n".join(out_lines) + "\n", encoding="utf-8")
        local_url = f"{REPO_RAW_BASE}/rules/{fname}"
        url_to_local[url] = local_url
        stats[fname] = {"upstream": url, "rules": rule_count, "patched_no_resolve": patched_ip}

    return url_to_local, stats


def collect_covered_domains(rule_files: list[Path]) -> tuple[set[str], set[str]]:
    """Collect exact and suffix domains already covered by mirrored RULE-SETs."""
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
        # Remove attributes like @cn / @!cn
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


def build_supplements(v2fly_dir: Path, mirrored_files: list[Path]) -> tuple[int, int]:
    """Build SupplementDirect.list and SupplementProxy.list with proxy-veto safety."""
    exact_cov, suffix_cov = collect_covered_domains(mirrored_files)

    # Fetch authoritative supplement candidates
    acl_cn = parse_clash_domain_list(fetch_text(ACL4SSR_CHINA_DOMAIN))
    acl_proxy = parse_clash_domain_list(fetch_text(ACL4SSR_PROXY_LITE))
    acl_gfw = parse_clash_domain_list(fetch_text(ACL4SSR_GFW))
    gfw_domains = parse_gfwlist(fetch_text(GFWLIST_URL))

    proxy_candidates = acl_proxy | acl_gfw | gfw_domains

    # Direct candidates: ACL4SSR ChinaDomain + v2fly cn (if cloned)
    direct_candidates = set(acl_cn)
    if v2fly_dir.is_dir():
        v2_cn = parse_v2fly_file(v2fly_dir, "cn")
        # Keep only well-known shorter domains from v2fly to avoid bloated rulesets
        direct_candidates |= {d for d in v2_cn if d.count(".") <= 2}

    # Proxy evidence strictly vetoes direct claims
    proxy_suffix_set = set(proxy_candidates)
    safe_direct: set[str] = set()
    for d in direct_candidates:
        if d.endswith(".cn"):
            # .cn is handled broadly by China.list / GEOIP; only skip if already covered
            pass
        if is_covered(d, exact_cov, suffix_cov):
            continue
        if is_covered(d, proxy_candidates, proxy_suffix_set):
            continue
        safe_direct.add(d)

    safe_proxy: set[str] = set()
    for d in proxy_candidates:
        if is_covered(d, exact_cov, suffix_cov):
            continue
        safe_proxy.add(d)

    direct_final = collapse_subdomains(safe_direct)
    proxy_final = collapse_subdomains(safe_proxy)

    direct_lines = [
        "# SupplementDirect.list — Auto-compiled daily from ACL4SSR ChinaDomain + v2fly/cn",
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


def extract_adblock_rules(sr_ad_text: str) -> list[str]:
    """Extract clean MITM-free REJECT rules from Johnshall sr_ad_only.conf."""
    rules: list[str] = []
    seen: set[str] = set()
    in_rule = False
    allowed_types = {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD"}
    for raw in sr_ad_text.replace("\r\n", "\n").splitlines():
        s = raw.strip()
        if re.match(r"^\[Rule\]\s*$", s, re.I):
            in_rule = True
            continue
        if re.match(r"^\[[^\]]+\]\s*$", s):
            in_rule = False
            continue
        if not in_rule or not s or s.startswith("#") or s.startswith(";"):
            continue
        code = s.split("#", 1)[0].strip()
        parts = [p.strip() for p in code.split(",")]
        if len(parts) < 3:
            continue
        rtype = parts[0].upper()
        policy = parts[2].upper()
        if rtype not in allowed_types:
            continue
        if not policy.startswith("REJECT"):
            continue
        norm = f"{rtype},{parts[1]},REJECT"
        if norm not in seen:
            seen.add(norm)
            rules.append(norm)
    if len(rules) < 500:
        raise RuntimeError(f"Unexpectedly low adblock rule count from sr_ad_only.conf: {len(rules)}")
    return rules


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
    """Apply strict DNS leak prevention and CGNAT bypass settings to [General]."""
    out: list[str] = []
    seen_keys: set[str] = set()

    overrides = {
        "dns-server": PROXY_DOH,
        "direct-dns-server": CN_DOH,
        "proxy-dns-server": CN_DOH,
        "fallback-dns-server": CN_DOH,
        "dns-fallback-system": "false",
        "allow-dns-all": "false",
        "ipv6": "false",
        "prefer-ipv6": "false",
        "dns-direct-system": "false",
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
            if key in ("skip-proxy", "tun-excluded-routes"):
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

    # Append any required DNS hardening keys missing from upstream [General]
    missing = [k for k in overrides if k not in seen_keys]
    if missing:
        out.append("")
        out.append("# [Auto DNS Leak-Prevention Patch]")
        for k in missing:
            out.append(f"{k} = {overrides[k]}")

    return out


DOMESTIC_RULESET_NAMES = (
    "China.list",
    "SupplementDirect.list",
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


FOREIGN_AD_FORCE_KEEP = (
    "doubleclick.net",
    "googlesyndication.com",
    "googleadservices.com",
    "adservice.google.com",
    "taboola.com",
    "outbrain.com",
    "adnxs.com",
    "adsrvr.org",
)


def is_force_kept_foreign_ad(domain: str) -> bool:
    return any(domain == d or domain.endswith(f".{d}") for d in FOREIGN_AD_FORCE_KEEP)


def filter_foreign_adblock_only(
    ad_rules: list[str],
    domestic_files: list[Path],
) -> tuple[list[str], int]:
    """Strip all Chinese/domestic ad rules so domestic apps/CDNs have 0% false-positive disruption."""
    cn_exact, cn_suffix = collect_covered_domains(domestic_files)
    kept: list[str] = []
    dropped = 0

    for line in ad_rules:
        parts = line.split(",")
        if len(parts) < 3:
            continue
        rtype = parts[0].upper()
        val = parts[1].strip().lower().strip(".")

        # 0. Force-keep pure foreign ad giants even if legacy dnsmasq-china-list listed them
        if rtype in ("DOMAIN", "DOMAIN-SUFFIX") and is_force_kept_foreign_ad(val):
            kept.append(line)
            continue

        # 1. Never block any .cn / Chinese IDN domains
        if val.endswith(".cn") or val == "cn" or val.endswith(".xn--fiqs8s") or val.endswith(".xn--fiqz9s"):
            dropped += 1
            continue

        # 2. Never block domains matching major domestic ecosystem/SDK/CDN keywords
        if any(kw in val for kw in CN_AD_PROTECTED_KEYWORDS):
            dropped += 1
            continue

        # 3. Never block any domain covered by domestic direct rulesets
        if rtype in ("DOMAIN", "DOMAIN-SUFFIX") and is_covered(val, cn_exact, cn_suffix):
            dropped += 1
            continue

        kept.append(line)

    return kept, dropped


def filter_adblock_overlaps(ad_rules: list[str], custom_rules: list[str]) -> list[str]:
    """Drop adblock REJECT lines explicitly overridden by user DIRECT/PROXY rules in custom-rules.txt."""
    override_domains: set[str] = set()
    for line in custom_rules:
        parts = [p.strip() for p in line.split(",")]
        if len(parts) >= 3 and parts[0].upper() in ("DOMAIN", "DOMAIN-SUFFIX") and parts[2].upper() in ("DIRECT", "PROXY"):
            override_domains.add(parts[1].lower())
    if not override_domains:
        return ad_rules
    kept: list[str] = []
    dropped = 0
    for line in ad_rules:
        parts = line.split(",")
        if len(parts) >= 2 and parts[1].lower() in override_domains:
            dropped += 1
            continue
        kept.append(line)
    if dropped:
        print(f"[INFO] Dropped {dropped} adblock rules overridden by custom-rules.txt")
    return kept


def enhance_proxy_group_section(lines: list[str]) -> list[str]:
    """Expand regional node regex filters so self-hosted/VPS/residential node names are matched reliably."""
    out: list[str] = []
    for raw in lines:
        s = raw.strip()
        if not s or s.startswith("#") or s.startswith(";") or "=" not in s:
            out.append(raw)
            continue
        group_name = s.split("=", 1)[0].strip()
        extras = REGION_REGEX_EXTRAS.get(group_name)
        if extras and "policy-regex-filter=" in s:
            existing_tokens = set(s.split("policy-regex-filter=", 1)[1].split("|"))
            to_add = [tok for tok in extras if tok not in existing_tokens]
            if to_add:
                out.append(raw.rstrip() + "|" + "|".join(to_add))
                continue
        out.append(raw)
    return out


def patch_host_section(lines: list[str]) -> list[str]:
    """Keep Apple/iCloud system DNS entries and localhost mapping."""
    out = list(lines)
    joined = "\n".join(out)
    if "*.apple.com" not in joined:
        out.append("*.apple.com = server:system")
    if "*.icloud.com" not in joined:
        out.append("*.icloud.com = server:system")
    if "localhost" not in joined:
        out.append("localhost = 127.0.0.1")
    return out


def build_config(
    *,
    upstream_text: str,
    url_to_local: dict[str, str],
    custom_rules: list[str],
    ad_rules: list[str] | None,
    with_groups: bool,
    title_label: str,
) -> str:
    sections = split_sections(upstream_text)
    header = [
        "# ============================================================",
        f"# shadowrocket-rules-auto — {title_label}",
        "# Generated automatically by GitHub Actions (Do NOT edit manually)",
        "# Policy: CN domains + CN IP -> DIRECT | Foreign + Unknown -> PROXY",
        "# DNS: Unknown domains pre-resolved via #proxy DoH -> GEOIP,CN -> FINAL,PROXY,force-remote-dns",
        "# Apple dual-account: Overseas-only Apple services -> PROXY; regular Apple -> DIRECT / [苹果服务] group",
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
            new_rules: list[str] = []

            # 1. User custom rules (highest priority)
            if custom_rules:
                new_rules.append("# --- 1. Custom Rules (custom-rules.txt) ---")
                new_rules.extend(custom_rules)

            # 2. Optional MITM-free foreign-only adblock rules (all domestic domains stripped)
            if ad_rules:
                new_rules.append(f"# --- 2. Foreign-Only AdBlock Rules ({len(ad_rules)} rules, MITM-free, 0 domestic disruption) ---")
                new_rules.extend(ad_rules)

            # 3. Apple overseas-only services (Apple TV+, Apple News, Apple Intelligence, Podcasts)
            # Placed BEFORE Apple.list so dual-account users get full-speed CN downloads AND working overseas services
            new_rules.append("# --- 3. Apple Overseas-Only Services (Dual-Account Optimization) ---")
            new_rules.append(f"RULE-SET,{REPO_RAW_BASE}/rules/AppleOverseas.list,PROXY")

            # 4. Upstream literal rules & mirrored RULE-SETs (preserve upstream order)
            new_rules.append("# --- 4. Mirrored Upstream Rulesets (all IP rules guarded with no-resolve) ---")
            for raw in sec_lines:
                s = raw.strip()
                if not s or s.startswith("#") or s.startswith(";"):
                    continue
                if s.upper().startswith("GEOIP,CN,") or s.upper().startswith("FINAL,"):
                    continue
                m = RULESET_RE.match(s)
                if m:
                    up_url, policy = m.group(1), m.group(2)
                    local_url = url_to_local.get(up_url)
                    if not local_url:
                        raise RuntimeError(f"Unmirrored RULE-SET encountered: {up_url}")
                    new_rules.append(f"RULE-SET,{local_url},{policy}")
                else:
                    fixed, _ = ensure_ip_no_resolve(s)
                    new_rules.append(fixed)

            # 5. Daily compiled supplements
            new_rules.append("# --- 5. Daily Compiled Supplements ---")
            new_rules.append(f"RULE-SET,{REPO_RAW_BASE}/rules/SupplementDirect.list,DIRECT")
            new_rules.append(f"RULE-SET,{REPO_RAW_BASE}/rules/SupplementProxy.list,PROXY")

            # 6. GEOIP CN secondary routing (intentionally without no-resolve, paired with #proxy DoH)
            new_rules.append("# --- 6. Unknown Domain IP Fallback & Final ---")
            new_rules.append("GEOIP,CN,DIRECT")
            new_rules.append("FINAL,PROXY,force-remote-dns")

            result_lines.extend(new_rules)
        elif low == "proxy group":
            if with_groups:
                result_lines.extend(enhance_proxy_group_section(sec_lines))
            else:
                result_lines.append("# No proxy groups in this edition.")
        elif low in ("url rewrite", "mitm"):
            # Keep empty to avoid forcing MITM CA certificate installation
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
    print("Fetching upstream Shadowrocket configs...")
    lazy_text = fetch_text(UPSTREAM_LAZY)
    lazy_group_text = fetch_text(UPSTREAM_LAZY_GROUP)
    ad_only_text = fetch_text(UPSTREAM_AD_ONLY)

    print("Mirroring all upstream RULE-SET files...")
    url_to_local, mirror_stats = mirror_rulesets(lazy_text, lazy_group_text)
    print(f"[OK] Mirrored {len(url_to_local)} RULE-SET files.")

    mirrored_paths = [RULES_DIR / fn for fn in mirror_stats] + [RULES_DIR / "AppleOverseas.list"]
    print("Compiling daily direct & proxy supplements...")
    n_dir, n_prx = build_supplements(ROOT / "v2fly-data" / "data", mirrored_paths)
    print(f"[OK] Supplements compiled: direct={n_dir}, proxy={n_prx}")

    # Preserve previous manifest before overwriting so verify.py can run shrinkage guard
    prev_manifest = ROOT / "manifest.json"
    if prev_manifest.is_file():
        (TMP_DIR / "prev_manifest.json").write_text(
            prev_manifest.read_text(encoding="utf-8"),
            encoding="utf-8",
        )

    custom_rules = load_custom_rules()
    print(f"[OK] Loaded {len(custom_rules)} custom rules.")

    ad_rules_raw = extract_adblock_rules(ad_only_text)
    domestic_paths = [RULES_DIR / name for name in DOMESTIC_RULESET_NAMES]
    ad_rules, cn_ad_dropped = filter_foreign_adblock_only(ad_rules_raw, domestic_paths)
    ad_rules = filter_adblock_overlaps(ad_rules, custom_rules)
    print(f"[OK] Foreign-only adblock rules: {len(ad_rules)} kept, {cn_ad_dropped} domestic rules stripped.")

    outputs = [
        ("lazy-dns.conf", lazy_text, None, False, "无策略组 · 基础版"),
        ("lazy-dns-ad.conf", lazy_text, ad_rules, False, "无策略组 · 仅去国外广告版（国内零误杀）"),
        ("lazy-dns-group.conf", lazy_group_text, None, True, "含策略组 · 基础版（双苹果账号推荐）"),
        ("lazy-dns-group-ad.conf", lazy_group_text, ad_rules, True, "含策略组 · 仅去国外广告版（国内零误杀）"),
    ]
    for fname, up_txt, ad_list, with_grp, label in outputs:
        rendered = build_config(
            upstream_text=up_txt,
            url_to_local=url_to_local,
            custom_rules=custom_rules,
            ad_rules=ad_list,
            with_groups=with_grp,
            title_label=label,
        )
        (ROOT / fname).write_text(rendered, encoding="utf-8")
        print(f"[OK] Wrote {fname} ({len(rendered.splitlines())} lines)")

    generate_qrcodes([o[0] for o in outputs])

    core_counts = {
        key: mirror_stats[f"{key}.list"]["rules"]
        for key in ("China", "Global", "Apple", "AI")
        if f"{key}.list" in mirror_stats
    }

    manifest = {
        "built_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "adblock_scope": "foreign-only",
        "mirrored_rulesets": len(mirror_stats),
        "core_ruleset_counts": core_counts,
        "supplement_direct": n_dir,
        "supplement_proxy": n_prx,
        "adblock_rules": len(ad_rules),
        "domestic_adblock_stripped": cn_ad_dropped,
        "custom_rules": len(custom_rules),
        "outputs": [o[0] for o in outputs],
    }
    (ROOT / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    print("[DONE] Build completed successfully.")


if __name__ == "__main__":
    main()
