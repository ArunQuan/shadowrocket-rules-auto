#!/usr/bin/env python3
"""Strict post-build audit for v4.5 Unified Shadowrocket config (single config lazy-dns-ad.conf + 5 Lite tables).

Audits:
  - Single-config hygiene: exactly 5 policy-free rules/lite/*.list tables, 0 policy groups, 0 speed-test
  - Zero overly-broad DOMAIN-KEYWORD / DOMAIN-WILDCARD / bare akadns.net / bare IPv4 domains / Vultr ASN / cross-layer duplicates
  - Shared canonical core business expectations (scripts/core_expectations.json) + boundary/synthetic/LAN-DNS tests
  - Full 100% pure-ad regression + protected e-commerce/payment/deep-link/core-app allowlist
  - Real UTC 168h fallback health window across ALL 5 upstream categories:
    lazy.conf, AWAvenue adblock, Sukka MicrosoftCN, per-file mirrors, and per-source supplements
"""

from __future__ import annotations

import fnmatch
import ipaddress
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPO_RAW_PREFIX = "https://raw.githubusercontent.com/ArunQuan/shadowrocket-rules-auto/main/"
UNIFIED_CONFIG = "lazy-dns-ad.conf"

LITE_FILES = [
    "DirectPriority.list",
    "Reject.list",
    "ProxyPriority.list",
    "China.list",
    "Global.list",
]

HARD_MINIMUMS = {
    "mirrored_rulesets": 30,
    "adblock_rules": 500,
    "microsoft_cn_rules": 30,
    "DirectPriority": 100,
    "Reject": 500,
    "ProxyPriority": 2_000,
    "China": 50_000,
    "Global": 10_000,
}

MAX_CONF_BYTES = 64 * 1024
MAX_FALLBACK_AGE_HOURS = 168.0
SHRINK_THRESHOLD_PCT = 25.0

FORBIDDEN_PROTECTED_REJECTS = (
    "img2.360buyimg.com",
    "mapi.m.jd.com",
    "kepler.jd.com",
    "hybrid.miniapp.taobao.com",
    "wcp.taobao.com",
    "baichuan-sdk.taobao.com",
    "gvideo.qpic.cn",
    "douyinpic.com",
    "byteimg.com",
    "xhscdn.com",
    "kwimgs.com",
    "adjust.cn",
    "adjust.com",
    "analytics.adjust.cn",
    "business-api.tiktok.com",
    "ads-api.twitter.com",
    "api-adservices.apple.com",
    "statics.woozooo.com",
    "heads-fa.spotify.com",
    "heads-ak.spotify.com.edgesuite.net",
    "video.dispatch.tc.qq.com",
    "vlive.qqvideo.tc.qq.com",
    "search.ixigua.com",
    "conf.hpplay.cn",
    "gslb.hpplay.cn",
    "vipauth.hpplay.cn",
    "sdkauth.hpplay.cn",
    "tvapp.hpplay.cn",
    "api.installer.xiaomi.com",
    "service.vmos.cn",
    "live-api.hktvmall.com",
    "weather-community-drcn.weather.dbankcloud.cn",
    "pay.sboot.cn",
    "static.cloudflareinsights.com",
    "collector.github.com",
    "googletagmanager.com",
    "google-analytics.com",
    "api.stripe.com",
    "www.paypal.com",
)

REQUIRED_STRICT_REJECTS = (
    "doubleclick.net",
    "doubleclick.cn",
    "googleadsserving.cn",
    "googlesyndication.com",
    "googleadservices.com",
    "taboola.com",
    "outbrain.com",
    "ad.12306.cn",
    "ad.qq.com",
    "c2.gdt.qq.com",
    "wxsnsad.tc.qq.com",
    "adeng.hpplay.cn",
    "ads-img-al.xhscdn.com",
    "pos.baidu.com",
    "ad.iot.360.cn",
)

FORBIDDEN_BROAD_RULES = (
    "domain-keyword,github",
    "domain-keyword,openai",
    "domain-keyword,paypal",
    "domain-keyword,aliyun",
    "domain-keyword,alicdn",
    "domain-keyword,officecdn",
    "domain-keyword,.tmall.com",
    "domain-keyword,jav",
    "domain-keyword,amazon",
    "domain-keyword,porn",
    "domain-keyword,spotify",
    "domain-keyword,-spotify-",
    "domain-keyword,-spotify-com",
    "domain-keyword,tiktok",
    "domain-keyword,telegram",
    "domain-keyword,twitter",
    "domain-keyword,facebook",
    "domain-keyword,antigravity",
    "domain-wildcard,windows-*.net",
    "domain-wildcard,amazonaws.*",
    "domain-wildcard,amazon.*",
    "domain-wildcard,apple.*",
    "domain-wildcard,iphone.*",
    "domain-wildcard,youtube.*",
    "domain-suffix,akadns.net",
    "domain-suffix,us-west-2.amazonaws.com",
    "domain-suffix,execute-api.us-east-1.amazonaws.com",
    "domain-suffix,execute-api.ap-southeast-1.amazonaws.com",
    "domain-suffix,s3-ap-southeast-1.amazonaws.com",
    "domain-suffix,edgesuite.net",
    "ip-asn,20473,no-resolve",
)

RULESET_RE = re.compile(r"^RULE-SET,(https://[^,\s]+),([^,\s]+)")
IP_RULE_RE = re.compile(r"^(IP-CIDR|IP-CIDR6|IP6-CIDR|IP-ASN|GEOIP),", re.I)
FORBIDDEN_NOISE_RE = re.compile(r"^(USER-AGENT|URL-REGEX|PROCESS-NAME),", re.I)
IPV4_KW_RE = re.compile(r"^DOMAIN-KEYWORD,\d{1,3}\.\d{1,3}\.\d{1,3}\.$", re.I)
IPV4_LITERAL_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
FORBIDDEN_POLICIES = {"DIRECT", "PROXY", "REJECT"}


def has_no_resolve(rule_line: str) -> bool:
    code = rule_line.split("#", 1)[0].strip()
    parts = [p.strip().lower() for p in code.split(",")]
    return "no-resolve" in parts[2:]


def check_ruleset_file(path: Path) -> list[str]:
    if not path.is_file():
        raise AssertionError(f"Missing ruleset file: {path}")
    active: list[str] = []
    for idx, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        s = raw.strip()
        if not s or s.startswith("#") or s.startswith(";"):
            continue
        if FORBIDDEN_NOISE_RE.match(s):
            raise AssertionError(f"Noise rule not stripped in {path.name}:{idx}: {s}")
        if IPV4_KW_RE.match(s):
            raise AssertionError(f"Bogus IP-prefix DOMAIN-KEYWORD in {path.name}:{idx}: {s}")
        parts = [p.strip() for p in s.split("#", 1)[0].split(",")]
        if len(parts) < 2:
            raise AssertionError(f"Malformed rule in {path.name}:{idx}: {s}")
        if parts[0].upper() in ("DOMAIN", "DOMAIN-SUFFIX") and IPV4_LITERAL_RE.match(parts[1].strip()):
            raise AssertionError(f"Bare IPv4 literal encoded as domain rule in {path.name}:{idx}: {s}")
        if len(parts) >= 3 and parts[2].upper() in FORBIDDEN_POLICIES:
            raise AssertionError(f"External RULE-SET must NOT include policy column in {path.name}:{idx}: {s}")
        if s.upper().startswith("IP-CIDR,") and ":" in parts[1]:
            raise AssertionError(f"IPv6 CIDR tagged as IP-CIDR in {path.name}:{idx}: {s}")
        if IP_RULE_RE.match(s) and not has_no_resolve(s):
            raise AssertionError(f"IP rule missing no-resolve in {path.name}:{idx}: {s}")
        low = s.split("#", 1)[0].strip().lower()
        if low in FORBIDDEN_BROAD_RULES:
            raise AssertionError(f"Overly broad/hijacking rule leaked into {path.name}:{idx}: {s}")
        active.append(s)
    if len(active) < 2:
        raise AssertionError(f"Ruleset {path} has too few active rules: {len(active)}")
    return active


def check_lite_rulesets() -> list[str]:
    lite_dir = ROOT / "rules" / "lite"
    counts: dict[str, int] = {}
    ad_domains: list[str] = []
    for fname in LITE_FILES:
        active = check_ruleset_file(lite_dir / fname)
        counts[fname[:-5]] = len(active)
        if fname == "Reject.list":
            if len(active) < HARD_MINIMUMS["adblock_rules"] or len(active) > 3000:
                raise AssertionError(f"Reject.list count out of range: {len(active)}")
            ad_set: set[str] = set()
            for idx, s in enumerate(active, 1):
                dom = s.split(",")[1].strip().lower().strip(".")
                ad_domains.append(dom)
                ad_set.add(dom)
                if dom in FORBIDDEN_PROTECTED_REJECTS:
                    raise AssertionError(f"Reject.list:{idx} leaked protected domain: {s}")
            for req in REQUIRED_STRICT_REJECTS:
                if req not in ad_set:
                    raise AssertionError(f"Reject.list missing required pure-ad domain: {req}")

    cn_low = {l.lower() for l in (lite_dir / "China.list").read_text(encoding="utf-8").splitlines()}
    for bad_cn in (
        "domain-suffix,xbox.com",
        "domain-suffix,xboxlive.com",
        "domain-suffix,microsoftonline.com",
        "domain-suffix,outlook.com",
        "domain-suffix,office.com",
        "domain-suffix,msauth.net",
        "domain-suffix,visualstudio.com",
        "domain-suffix,windows.com",
        "domain-suffix,windows.net",
        "domain-suffix,aka.ms",
        "domain-suffix,oracle.com",
        "domain-suffix,byteglb.com",
        "domain-suffix,byteoversea.net",
        "domain-suffix,gryphline.net",
        "domain-suffix,easebar.com",
    ):
        if bad_cn in cn_low:
            raise AssertionError(f"rules/lite/China.list still contains {bad_cn}!")

    # Verify zero cross-layer duplicates of non-domain rules (IP-CIDR / IP-ASN / DOMAIN-KEYWORD / DOMAIN-WILDCARD)
    seen_non_domain: dict[str, str] = {}
    for fname in LITE_FILES:
        if fname == "Reject.list":
            continue
        for ln in (lite_dir / fname).read_text(encoding="utf-8").splitlines():
            s = ln.strip()
            if not s or s.startswith(("#", ";")):
                continue
            rt = s.split(",", 1)[0].strip().upper()
            if rt not in ("DOMAIN", "DOMAIN-SUFFIX"):
                k = s.lower()
                if k in seen_non_domain:
                    raise AssertionError(f"Duplicate non-domain rule {s} across {seen_non_domain[k]} and {fname}")
                seen_non_domain[k] = fname

    dp_low = {l.lower() for l in (lite_dir / "DirectPriority.list").read_text(encoding="utf-8").splitlines()}
    for bad_dp in (
        "domain-suffix,steamusercontent.com",
        "domain-suffix,steamserver.net",
        "domain-suffix,cm.steampowered.com",
        "domain-suffix,msecnd.net",
        "domain-suffix,s-msedge.net",
    ):
        if bad_dp in dp_low:
            raise AssertionError(f"rules/lite/DirectPriority.list still contains {bad_dp}!")

    pp_low = {l.lower() for l in (lite_dir / "ProxyPriority.list").read_text(encoding="utf-8").splitlines()}
    for bad_pp in (
        "domain-suffix,paypal.com.cn",
        "domain-suffix,amazon.cn",
        "domain-suffix,z.cn",
        "domain-suffix,shanghaidisneyresort.com",
        "domain-suffix,csgo.com.cn",
        "domain-suffix,dota2.com.cn",
        "domain-suffix,sony.com.cn",
        "domain-suffix,nintendoswitch.com.cn",
        "domain-suffix,ggpht.cn",
        "domain-suffix,challenges.cloudflare.com",
    ):
        if bad_pp in pp_low:
            raise AssertionError(f"rules/lite/ProxyPriority.list still contains misclassified CN/infra domain {bad_pp}!")

    print(f"[PASS] rules/lite/ (5 merged tables verified policy-free + no-resolve + surgical CN/infra hygiene): {counts}")
    return ad_domains


def check_unified_config() -> None:
    confs = sorted(p.name for p in ROOT.glob("*.conf"))
    if confs != [UNIFIED_CONFIG]:
        raise AssertionError(f"Expected single unified config [{UNIFIED_CONFIG}], found {confs}")

    path = ROOT / UNIFIED_CONFIG
    size_bytes = path.stat().st_size
    if size_bytes > MAX_CONF_BYTES:
        raise AssertionError(f"{UNIFIED_CONFIG} exceeds size limit ({size_bytes} > {MAX_CONF_BYTES})")

    text = path.read_text(encoding="utf-8")
    for snip in (
        "dns-server = https://1.1.1.1/dns-query#proxy,https://8.8.8.8/dns-query#proxy",
        "direct-dns-server = 223.5.5.5,119.29.29.29,https://223.5.5.5/dns-query",
        "proxy-dns-server = 223.5.5.5,119.29.29.29,https://223.5.5.5/dns-query",
        "fallback-dns-server = https://8.8.8.8/dns-query#proxy,https://1.1.1.1/dns-query#proxy",
        "dns-fallback-system = false",
        "dns-direct-system = false",
        "allow-dns-svcb = false",
        "hijack-dns = 8.8.8.8:53,8.8.4.4:53,1.1.1.1:53,1.0.0.1:53",
        "block-quic = all-proxy",
        "ipv6 = false",
        "100.64.0.0/10",
        "captive.apple.com = server:system",
        "time.apple.com = server:system",
        "miwifi.com = server:system",
        "tplogin.cn = server:system",
        "router.asus.com = server:system",
        "*.lan = server:system",
        "*.home.arpa = server:system",
        "*.internal = server:system",
        "*.localdomain = server:system",
        "localhost = 127.0.0.1",
        "FINAL,PROXY,force-remote-dns",
    ):
        if snip not in text:
            raise AssertionError(f"{UNIFIED_CONFIG} missing directive: {snip}")

    skip_proxy_lines = [l for l in text.splitlines() if l.strip().lower().startswith("skip-proxy")]
    if not skip_proxy_lines:
        raise AssertionError(f"{UNIFIED_CONFIG} missing skip-proxy line")
    for req_sp in ("time.apple.com", "captive.apple.com", "miwifi.com", "tplogin.cn", "router.asus.com", "*.lan", "*.home.arpa"):
        if req_sp not in skip_proxy_lines[0]:
            raise AssertionError(f"{UNIFIED_CONFIG} skip-proxy missing {req_sp}")

    active_text = "\n".join(l for l in text.splitlines() if not l.strip().startswith("#") and not l.strip().startswith(";"))
    for bad in (
        "*.apple.com = server:system",
        "*.icloud.com = server:system",
        "allow-dns-all = false",
        "[Proxy Group]",
        "url-test",
        "www.baidu.com",
    ):
        if bad in active_text:
            raise AssertionError(f"{UNIFIED_CONFIG} contains forbidden active directive: {bad}")

    in_rule = False
    bare_geoip = 0
    ruleset_order: list[tuple[str, str]] = []
    for idx, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if re.match(r"^\[Rule\]\s*$", s, re.I):
            in_rule = True
            continue
        if re.match(r"^\[[^\]]+\]\s*$", s):
            in_rule = False
            continue
        if not in_rule or not s or s.startswith("#") or s.startswith(";"):
            continue
        m = RULESET_RE.match(s)
        if m:
            url, policy = m.group(1), m.group(2)
            if not url.startswith(REPO_RAW_PREFIX):
                raise AssertionError(f"{UNIFIED_CONFIG}:{idx} external RULE-SET: {url}")
            rel = url[len(REPO_RAW_PREFIX):]
            ruleset_order.append((rel, policy))
            continue
        if IP_RULE_RE.match(s):
            if s.upper() == "GEOIP,CN,DIRECT":
                bare_geoip += 1
            elif not has_no_resolve(s):
                raise AssertionError(f"{UNIFIED_CONFIG}:{idx} unguarded IP rule: {s}")

    expected_order = [
        ("rules/lite/DirectPriority.list", "DIRECT"),
        ("rules/lite/Reject.list", "REJECT"),
        ("rules/lite/ProxyPriority.list", "PROXY"),
        ("rules/lite/China.list", "DIRECT"),
        ("rules/lite/Global.list", "PROXY"),
    ]
    if ruleset_order != expected_order:
        raise AssertionError(f"{UNIFIED_CONFIG} RULE-SET mismatch:\n  expected={expected_order}\n  actual={ruleset_order}")
    if bare_geoip != 1:
        raise AssertionError(f"{UNIFIED_CONFIG} expected 1 GEOIP,CN,DIRECT, got {bare_geoip}")

    print(f"[PASS] {UNIFIED_CONFIG}: {size_bytes / 1024:.1f}KB, rulesets=5 (Lite), groups=0, url-test=0")


class ConfigRouter:
    def __init__(self, fname: str) -> None:
        self.fname = fname
        text = (ROOT / fname).read_text(encoding="utf-8")
        in_rule = False
        self.compiled: list[tuple[str, str, str, str]] = []
        for raw in text.splitlines():
            s = raw.strip()
            if re.match(r"^\[Rule\]\s*$", s, re.I):
                in_rule = True
                continue
            if re.match(r"^\[[^\]]+\]\s*$", s):
                in_rule = False
                continue
            if not in_rule or not s or s.startswith("#") or s.startswith(";"):
                continue
            parts = [p.strip() for p in s.split(",")]
            rtype = parts[0].upper()
            if rtype == "RULE-SET":
                url, policy = parts[1], parts[2]
                rel = url[len(REPO_RAW_PREFIX):]
                for ln in (ROOT / rel).read_text(encoding="utf-8").splitlines():
                    ls = ln.strip()
                    if not ls or ls.startswith("#") or ls.startswith(";"):
                        continue
                    lp = [x.strip() for x in ls.split(",")]
                    self.compiled.append((lp[0].upper(), lp[1].lower(), policy, rel))
            elif rtype == "FINAL":
                self.compiled.append(("FINAL", "*", parts[1], fname))
            elif rtype == "GEOIP":
                self.compiled.append(("GEOIP", parts[1].upper(), parts[2], fname))
            elif len(parts) >= 3:
                self.compiled.append((rtype, parts[1].lower(), parts[2], fname))

    def eval_one(self, target: str, fake_geoip: str | None = None) -> tuple[str, str]:
        ip_obj = None
        dom = ""
        try:
            ip_obj = ipaddress.ip_address(target)
        except ValueError:
            dom = target.lower().strip(".")
        for rtype, val, policy, src in self.compiled:
            if ip_obj is None:
                if rtype == "DOMAIN" and dom == val:
                    return policy, src
                if rtype == "DOMAIN-SUFFIX" and (dom == val or dom.endswith("." + val)):
                    return policy, src
                if rtype == "DOMAIN-KEYWORD" and val in dom:
                    return policy, src
                if rtype == "DOMAIN-WILDCARD" and fnmatch.fnmatchcase(dom, val):
                    return policy, src
                if rtype == "GEOIP" and fake_geoip and fake_geoip.upper() == val:
                    return policy, src
                if rtype == "FINAL":
                    return policy, src
            else:
                if rtype in ("IP-CIDR", "IP-CIDR6"):
                    try:
                        if ip_obj in ipaddress.ip_network(val, strict=False):
                            return policy, src
                    except ValueError:
                        pass
                if rtype == "GEOIP" and fake_geoip and fake_geoip.upper() == val:
                    return policy, src
                if rtype == "FINAL":
                    return policy, src
        return "NONE", "NONE"

    def assert_cases(self, cases: list[tuple[str, str | None, str]], label: str) -> None:
        failures = []
        for target, geo, expected in cases:
            actual, src = self.eval_one(target, geo)
            if actual != expected:
                failures.append(f"  {target} (geo={geo}): expected={expected}, actual={actual} via {src}")
        if failures:
            raise AssertionError(f"Routing {label} failed for {self.fname} ({len(failures)} failures):\n" + "\n".join(failures[:25]))
        print(f"[PASS] {self.fname}: {label} passed {len(cases)}/{len(cases)}")


def check_upstream_health(cur: dict | None = None) -> None:
    if cur is None:
        cur = json.loads((ROOT / "manifest.json").read_text(encoding="utf-8"))
    age_hours = float(cur.get("fallback_age_hours", 0.0))
    ad_hours = float(cur.get("adblock_fallback_age_hours", 0.0))
    ms_hours = float(cur.get("microsoft_cn_fallback_age_hours", 0.0))
    last_ok = cur.get("last_success_at", "unknown")
    if age_hours > MAX_FALLBACK_AGE_HOURS:
        raise AssertionError(f"Upstream lazy.conf fallback exceeded 168h (age={age_hours}h, last_ok={last_ok})!")
    if ad_hours > MAX_FALLBACK_AGE_HOURS:
        raise AssertionError(f"AWAvenue adblock cache fallback exceeded 168h (age={ad_hours}h)!")
    if ms_hours > MAX_FALLBACK_AGE_HOURS:
        raise AssertionError(f"MicrosoftCN Sukka fallback exceeded 168h (age={ms_hours}h)!")
    for fn, meta in (cur.get("mirrored_fallback_files") or {}).items():
        f_age = float(meta.get("fallback_age_hours", 0.0))
        if f_age > MAX_FALLBACK_AGE_HOURS:
            raise AssertionError(f"Mirrored ruleset {fn} fallback exceeded 168h (age={f_age}h)!")
    for fn, meta in (cur.get("supplement_fallback_files") or {}).items():
        s_age = float(meta.get("fallback_age_hours", 0.0))
        if s_age > MAX_FALLBACK_AGE_HOURS:
            raise AssertionError(f"Supplement source {fn} fallback exceeded 168h (age={s_age}h)!")
    print(
        f"[OK] Upstream health clean (last_success_at={last_ok}, lazy_age={age_hours}h, "
        f"adblock_age={ad_hours}h, ms_cn_age={ms_hours}h, "
        f"mirror_fb={len(cur.get('mirrored_fallback_files') or {})}, "
        f"supp_fb={len(cur.get('supplement_fallback_files') or {})})."
    )


def check_shrinkage() -> None:
    cur = json.loads((ROOT / "manifest.json").read_text(encoding="utf-8"))
    cur_flat = {
        "mirrored_rulesets": int(cur.get("mirrored_rulesets", 0)),
        "adblock_rules": int(cur.get("adblock_rules", 0)),
        "microsoft_cn_rules": int(cur.get("microsoft_cn_rules", 0)),
    }
    for k, v in (cur.get("lite_ruleset_counts") or {}).items():
        cur_flat[k] = int(v)

    for key, floor in HARD_MINIMUMS.items():
        val = cur_flat.get(key, 0)
        if val < floor:
            raise AssertionError(f"Hard minimum violated for {key}: {val} < {floor}")
        print(f"[OK] floor {key}: {val} >= {floor}")

    prev_path = ROOT / "tmp" / "prev_manifest.json"
    if not prev_path.is_file():
        return
    prev = json.loads(prev_path.read_text(encoding="utf-8"))
    if prev.get("schema_version") != cur.get("schema_version"):
        print(f"[INFO] schema_version changed ({prev.get('schema_version')} -> {cur.get('schema_version')}); skipping cross-schema delta.")
        return

    prev_flat = {
        "mirrored_rulesets": int(prev.get("mirrored_rulesets", 0)),
        "adblock_rules": int(prev.get("adblock_rules", 0)),
        "microsoft_cn_rules": int(prev.get("microsoft_cn_rules", 0)),
    }
    for k, v in (prev.get("lite_ruleset_counts") or {}).items():
        prev_flat[k] = int(v)

    for key, prev_val in prev_flat.items():
        if prev_val <= 0 or key not in cur_flat:
            continue
        cur_val = cur_flat[key]
        shrink_pct = (prev_val - cur_val) / prev_val * 100.0
        if shrink_pct > SHRINK_THRESHOLD_PCT:
            raise AssertionError(f"Shrinkage alert for {key}: {prev_val} -> {cur_val} (-{shrink_pct:.1f}%)")


def main() -> None:
    ad_domains = check_lite_rulesets()
    check_unified_config()

    router = ConfigRouter(UNIFIED_CONFIG)
    policy_map = {"direct": "DIRECT", "proxy": "PROXY", "block": "REJECT"}

    # 1. Shared canonical core business expectations (identical JSON file shared with v2ray-rules-auto)
    exp_doc = json.loads((ROOT / "scripts" / "core_expectations.json").read_text(encoding="utf-8"))
    shared_cases = [(c["host"], None, policy_map[c["expected"]]) for c in exp_doc["cases"]]
    router.assert_cases(shared_cases, f"shared canonical core expectations ({len(shared_cases)})")

    # 2. Extra Shadowrocket-specific boundary, synthetic anti-keyword, iOS system-bypass, IPv6, and unknown-IP fallback anchors
    extra_cases: list[tuple[str, str | None, str]] = [
        ("fc00::1", None, "DIRECT"),
        ("router.asus.com", None, "DIRECT"),
        ("miwifi.com", None, "DIRECT"),
        ("tplogin.cn", None, "DIRECT"),
        ("captive.apple.com", None, "DIRECT"),
        ("time.apple.com", None, "DIRECT"),
        ("hellogithub.com", None, "DIRECT"),
        ("foo.hellogithub.com", None, "DIRECT"),
        ("githubim.com", None, "DIRECT"),
        ("kkgithub.com", None, "DIRECT"),
        ("github.example.cn", None, "DIRECT"),
        ("api.openai.example.cn", None, "DIRECT"),
        ("my-spotify-blog.cn", None, "DIRECT"),
        ("export.sporn.com", "CN", "DIRECT"),
        ("random-cn-site.akadns.net", "CN", "DIRECT"),
        ("aliyun.example.org", None, "PROXY"),
        ("foo.officecdn.example.org", None, "PROXY"),
        ("windows-abc.net", None, "PROXY"),
        ("unlisted-java-cn.unlisted-test-99173.com", "CN", "DIRECT"),
        ("aws.amazon.com.cn", None, "DIRECT"),
        ("amazonaws.com.cn", None, "DIRECT"),
        ("live.cn", None, "DIRECT"),
        ("ocsp.digicert.cn", None, "DIRECT"),
        ("dispatcher.is.autonavi.com", None, "DIRECT"),
        ("github-avatars.oss-cn-hongkong.aliyuncs.com", None, "DIRECT"),
        ("steam.apac.qtlglb.com", None, "DIRECT"),
        ("beibao.com.cn", None, "DIRECT"),
        ("amazonwebservices.cn", None, "DIRECT"),
        ("awsstatic.cn", None, "DIRECT"),
        ("nwcdcloud.cn", None, "DIRECT"),
        ("random-shared.msecnd.net", None, "PROXY"),
        ("random-shared.s-msedge.net", None, "PROXY"),
        ("unlisted-cn-cdn.unlisted-test-99173.com", "CN", "DIRECT"),
        ("unlisted-us-site.unlisted-test-99173.com", "US", "PROXY"),
    ]
    router.assert_cases(extra_cases, f"boundary & synthetic anti-overmatch anchors ({len(extra_cases)})")

    # 3. Full 100% pure-ad regression
    router.assert_cases([(d, None, "REJECT") for d in ad_domains], f"FULL pure-ad regression ({len(ad_domains)})")

    check_upstream_health()
    check_shrinkage()
    print("[ALL PASS] v4.5 Unified (1 config, 5 tables, shared core expectations, 0 akadns/broad/dup leaks, 100% ad regression & 168h guard) passed.")


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print(f"[FAIL] {e}", file=sys.stderr)
        sys.exit(1)
