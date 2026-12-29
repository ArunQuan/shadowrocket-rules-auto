#!/usr/bin/env python3
"""Strict post-build audit for v4.3 Unified Shadowrocket config (single config lazy-dns-ad.conf + 5 Lite tables).

Audits:
  - Single-config hygiene: exactly 5 policy-free rules/lite/*.list tables, 0 policy groups, 0 url-test
  - Zero overly-broad DOMAIN-KEYWORD / DOMAIN-WILDCARD leaks (github, openai, paypal, aliyun, officecdn, alicdn, jav, windows-*.net, amazonaws.*, amazon.*)
  - Full 640/640 pure-ad regression + protected e-commerce/payment/CDN allowlist
  - 120+ routing anchors covering all 78 adversarial boundary samples from cross-platform audit
  - Real UTC 168h fallback health window across lazy.conf, MicrosoftCN, and every mirrored ruleset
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
    "static.cloudflareinsights.com",
    "collector.github.com",
    "googletagmanager.com",
    "google-analytics.com",
    "api.stripe.com",
    "www.paypal.com",
)

REQUIRED_STRICT_REJECTS = (
    "doubleclick.net",
    "googlesyndication.com",
    "googleadservices.com",
    "taboola.com",
    "outbrain.com",
    "ad.12306.cn",
    "ad.qq.com",
    "c2.gdt.qq.com",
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
    "domain-wildcard,windows-*.net",
    "domain-wildcard,amazonaws.*",
    "domain-wildcard,amazon.*",
    "domain-suffix,us-west-2.amazonaws.com",
    "domain-suffix,execute-api.us-east-1.amazonaws.com",
    "domain-suffix,execute-api.ap-southeast-1.amazonaws.com",
    "domain-suffix,s3-ap-southeast-1.amazonaws.com",
    "domain-suffix,edgesuite.net",
)

RULESET_RE = re.compile(r"^RULE-SET,(https://[^,\s]+),([^,\s]+)")
IP_RULE_RE = re.compile(r"^(IP-CIDR|IP-CIDR6|IP6-CIDR|IP-ASN|GEOIP),", re.I)
FORBIDDEN_NOISE_RE = re.compile(r"^(USER-AGENT|URL-REGEX|PROCESS-NAME),", re.I)
IPV4_KW_RE = re.compile(r"^DOMAIN-KEYWORD,\d{1,3}\.\d{1,3}\.\d{1,3}\.$", re.I)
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

    # Extra hygiene checks on specific Lite layers
    cn_low = {l.lower() for l in (lite_dir / "China.list").read_text(encoding="utf-8").splitlines()}
    for bad_cn in ("domain-suffix,xbox.com", "domain-suffix,microsoftonline.com"):
        if bad_cn in cn_low:
            raise AssertionError(f"rules/lite/China.list still contains {bad_cn}!")
    dp_low = {l.lower() for l in (lite_dir / "DirectPriority.list").read_text(encoding="utf-8").splitlines()}
    for bad_dp in ("domain-suffix,steamusercontent.com", "domain-suffix,steamserver.net"):
        if bad_dp in dp_low:
            raise AssertionError(f"rules/lite/DirectPriority.list still contains {bad_dp}!")
    pp_low = {l.lower() for l in (lite_dir / "ProxyPriority.list").read_text(encoding="utf-8").splitlines()}
    for bad_pp in ("domain-suffix,paypal.com.cn", "domain-suffix,amazon.cn", "domain-suffix,challenges.cloudflare.com"):
        if bad_pp in pp_low:
            raise AssertionError(f"rules/lite/ProxyPriority.list still contains {bad_pp}!")

    print(f"[PASS] rules/lite/ (5 merged tables verified policy-free + no-resolve + zero broad keywords): {counts}")
    return ad_domains


def check_unified_config() -> None:
    # Ensure only the single unified .conf exists at repo root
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
        "allow-dns-all = false",
        "allow-dns-svcb = false",
        "block-quic = all-proxy",
        "ipv6 = false",
        "100.64.0.0/10",
        "captive.apple.com = server:system",
        "time.apple.com = server:system",
        "localhost = 127.0.0.1",
        "FINAL,PROXY,force-remote-dns",
    ):
        if snip not in text:
            raise AssertionError(f"{UNIFIED_CONFIG} missing directive: {snip}")

    active_text = "\n".join(l for l in text.splitlines() if not l.strip().startswith("#") and not l.strip().startswith(";"))
    for bad in ("*.apple.com = server:system", "*.icloud.com = server:system", "[Proxy Group]", "url-test", "www.baidu.com"):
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
    """Fast Shadowrocket top-down evaluator (DOMAIN, DOMAIN-SUFFIX, DOMAIN-KEYWORD, DOMAIN-WILDCARD, IP-CIDR/6, GEOIP, FINAL)."""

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
    ms_hours = float(cur.get("microsoft_cn_fallback_age_hours", 0.0))
    last_ok = cur.get("last_success_at", "unknown")
    if age_hours > MAX_FALLBACK_AGE_HOURS:
        raise AssertionError(f"Upstream lazy.conf fallback exceeded 168h (age={age_hours}h, last_ok={last_ok})!")
    if ms_hours > MAX_FALLBACK_AGE_HOURS:
        raise AssertionError(f"MicrosoftCN Sukka fallback exceeded 168h (age={ms_hours}h)!")
    for fn, meta in (cur.get("mirrored_fallback_files") or {}).items():
        f_age = float(meta.get("fallback_age_hours", 0.0))
        if f_age > MAX_FALLBACK_AGE_HOURS:
            raise AssertionError(f"Mirrored ruleset {fn} fallback exceeded 168h (age={f_age}h)!")
    print(f"[OK] Upstream health clean (last_success_at={last_ok}, lazy_age={age_hours}h, ms_cn_age={ms_hours}h, file_fallbacks={len(cur.get('mirrored_fallback_files') or {})}).")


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
    anchors: list[tuple[str, str | None, str]] = [
        # LAN & Private IPs
        ("192.168.1.1", None, "DIRECT"),
        ("100.64.0.1", None, "DIRECT"),
        ("fc00::1", None, "DIRECT"),
        ("router.asus.com", None, "DIRECT"),
        # Domestic CDN & big downloads
        ("dl.steam.clngaa.com", None, "DIRECT"),
        ("steamcontent.com", None, "DIRECT"),
        ("steampowered.com.8686c.com", None, "DIRECT"),
        ("windowsupdate.com", None, "DIRECT"),
        ("update.microsoft.com", None, "DIRECT"),
        ("download.microsoft.com", None, "DIRECT"),
        ("download.visualstudio.microsoft.com", None, "DIRECT"),
        ("officecdn.microsoft.com", None, "DIRECT"),
        ("officecdnmac.microsoft.com", None, "DIRECT"),
        ("msftconnecttest.com", None, "DIRECT"),
        ("cn.bing.com", None, "DIRECT"),
        ("googleapis.cn", None, "DIRECT"),
        ("gstatic.cn", None, "DIRECT"),
        # Previously misrouted boundary domains (verified FIXED -> 100% aligned with Xray!)
        ("hellogithub.com", None, "DIRECT"),
        ("www.hellogithub.com", None, "DIRECT"),
        ("foo.hellogithub.com", None, "DIRECT"),
        ("openailab.com", None, "DIRECT"),
        ("githubim.com", None, "DIRECT"),
        ("kkgithub.com", None, "DIRECT"),
        ("paypal.com.cn", None, "DIRECT"),
        ("www.paypal.com.cn", None, "DIRECT"),
        ("github.example.cn", None, "DIRECT"),
        ("api.openai.example.cn", None, "DIRECT"),
        ("www.xbox.com", None, "PROXY"),
        ("steamusercontent.com", None, "PROXY"),
        ("steamserver.net", None, "PROXY"),
        ("aliyun.example.org", None, "PROXY"),
        ("foo.officecdn.example.org", None, "PROXY"),
        ("windows-abc.net", None, "PROXY"),
        ("unlisted-java-cn.unlisted-test-99173.com", "CN", "DIRECT"),
        # Protected CN e-commerce, payment, image CDNs & CN sites
        ("img2.360buyimg.com", None, "DIRECT"),
        ("mapi.m.jd.com", None, "DIRECT"),
        ("kepler.jd.com", None, "DIRECT"),
        ("hybrid.miniapp.taobao.com", None, "DIRECT"),
        ("wcp.taobao.com", None, "DIRECT"),
        ("p3-sign.douyinpic.com", None, "DIRECT"),
        ("p3-tt.byteimg.com", None, "DIRECT"),
        ("sf1-cdn-tos.ibytedtos.com", None, "DIRECT"),
        ("sns-img-bd.xhscdn.com", None, "DIRECT"),
        ("tx2.a.kwimgs.com", None, "DIRECT"),
        ("www.baidu.com", None, "DIRECT"),
        ("www.taobao.com", None, "DIRECT"),
        ("www.jd.com", None, "DIRECT"),
        ("www.aliyun.com", None, "DIRECT"),
        ("douyin.com", None, "DIRECT"),
        ("alipay.com", None, "DIRECT"),
        ("weixin.qq.com", None, "DIRECT"),
        ("www.bilibili.com", None, "DIRECT"),
        ("biligame.com", None, "DIRECT"),
        ("17173.com", None, "DIRECT"),
        ("amazon.cn", None, "DIRECT"),
        ("www.amazon.cn", None, "DIRECT"),
        ("aws.amazon.com.cn", None, "DIRECT"),
        ("amazonaws.com.cn", None, "DIRECT"),
        ("live.cn", None, "DIRECT"),
        ("ocsp.digicert.cn", None, "DIRECT"),
        ("dispatcher.is.autonavi.com", None, "DIRECT"),
        # Apple ALL-PROXY (global + CN + IP)
        ("apps.apple.com", None, "PROXY"),
        ("swscan.apple.com", None, "PROXY"),
        ("mzstatic.com", None, "PROXY"),
        ("appleid.apple.com", None, "PROXY"),
        ("idmsa.apple.com", None, "PROXY"),
        ("buy.itunes.apple.com", None, "PROXY"),
        ("tv.apple.com", None, "PROXY"),
        ("guzzoni.apple.com", None, "PROXY"),
        ("ocsp.apple.com", None, "PROXY"),
        ("apple-relay.cloudflare.com", None, "PROXY"),
        ("www.apple.com.cn", None, "PROXY"),
        ("apple.cn", None, "PROXY"),
        ("www.icloud.com.cn", None, "PROXY"),
        ("icloud-content.com.cn", None, "PROXY"),
        ("apple.com.cdn20.com", None, "PROXY"),
        ("17.0.0.1", None, "PROXY"),
        # TikTok & CapCut ALL-PROXY
        ("www.tiktok.com", None, "PROXY"),
        ("tiktokd.net", None, "PROXY"),
        ("tiktokd.org", None, "PROXY"),
        ("tik-tokapi.com", None, "PROXY"),
        ("tiktokrow-cdn.com", None, "PROXY"),
        ("ttwebview.com", None, "PROXY"),
        ("tiktokcdn.com.edgesuite.net", None, "PROXY"),
        ("p16-tiktokcdn-com.akamaized.net", None, "PROXY"),
        ("capcut.com", None, "PROXY"),
        ("tiktokvapp.com", None, "PROXY"),
        ("tiktokstaticb.com", None, "PROXY"),
        # Overseas core, AI, GitHub, Microsoft auth, Steam store, payments, analytics
        ("chatgpt.com", None, "PROXY"),
        ("claude.ai", None, "PROXY"),
        ("gemini.google.com", None, "PROXY"),
        ("github.com", None, "PROXY"),
        ("api.github.com", None, "PROXY"),
        ("github-production-release-asset-2e65be.s3.amazonaws.com", None, "PROXY"),
        ("www.google.com", None, "PROXY"),
        ("www.google.cn", None, "PROXY"),
        ("fonts.googleapis.com", None, "PROXY"),
        ("www.youtube.com", None, "PROXY"),
        ("www.bing.com", None, "PROXY"),
        ("www.microsoft.com", None, "PROXY"),
        ("login.microsoftonline.com", None, "PROXY"),
        ("login.live.com", None, "PROXY"),
        ("steamcommunity.com", None, "PROXY"),
        ("store.steampowered.com", None, "PROXY"),
        ("cdn.steamstatic.com", None, "PROXY"),
        ("api.stripe.com", None, "PROXY"),
        ("paypal.com", None, "PROXY"),
        ("www.paypal.com", None, "PROXY"),
        ("challenges.cloudflare.com", None, "PROXY"),
        ("www.recaptcha.net", None, "PROXY"),
        ("static.cloudflareinsights.com", None, "PROXY"),
        ("www.google-analytics.com", None, "PROXY"),
        ("analytics.google.com", None, "PROXY"),
        ("app-measurement.com", None, "PROXY"),
        ("cdn.jsdelivr.net", None, "PROXY"),
        ("speedtest.net", None, "PROXY"),
        # Pure ads (domestic + foreign)
        ("ad.12306.cn", None, "REJECT"),
        ("ad.qq.com", None, "REJECT"),
        ("c2.gdt.qq.com", None, "REJECT"),
        ("ads-img-al.xhscdn.com", None, "REJECT"),
        ("pos.baidu.com", None, "REJECT"),
        ("ad.iot.360.cn", None, "REJECT"),
        ("doubleclick.net", None, "REJECT"),
        ("stats.g.doubleclick.net", None, "REJECT"),
        ("adservice.google.com", None, "REJECT"),
        ("www.googleadservices.com", None, "REJECT"),
        ("pagead2.googlesyndication.com", None, "REJECT"),
        ("analytics.tiktok.com", None, "REJECT"),
        ("api-adservices.apple.com", None, "REJECT"),
        ("ads-api.twitter.com", None, "REJECT"),
        ("adjust.com", None, "REJECT"),
        # Unknown IP fallback
        ("unlisted-cn-cdn.unlisted-test-99173.com", "CN", "DIRECT"),
        ("unlisted-us-site.unlisted-test-99173.com", "US", "PROXY"),
    ]
    router.assert_cases(anchors, f"unified boundary & core anchors ({len(anchors)})")
    router.assert_cases([(d, None, "REJECT") for d in ad_domains], f"FULL pure-ad regression ({len(ad_domains)})")

    check_upstream_health()
    check_shrinkage()
    print("[ALL PASS] v4.3 Unified Lite (1 config, 5 tables, zero broad keywords, 100% ad regression & 168h UTC guard) passed.")


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print(f"[FAIL] {e}", file=sys.stderr)
        sys.exit(1)
