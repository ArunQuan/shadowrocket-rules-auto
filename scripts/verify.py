#!/usr/bin/env python3
"""Strict post-build audit for v5.0 Unified Policy v1.0 Shadowrocket config (single config + 6 Lite tables).

Audits:
  - Exact Policy v1.0 priority order across 6 policy-free Lite tables + GEOIP,CN,DIRECT,no-resolve + FINAL,PROXY,force-remote-dns
  - Zero Apple bypass in [Host], skip-proxy, or DirectPriority.list (captive.apple.com & time.apple.com -> PROXY)
  - Zero Microsoft CN / blanket SteamCN / bare DOMAIN-SUFFIX,cn / akadns.net / Vultr ASN / cross-layer duplicates
  - Mathematical zero-overlap check between China.list and every protected overseas domain / ancestor suffix
  - Shared Policy v1.0 core_expectations.json evaluated under BOTH fake_geoip="US" AND fake_geoip="CN"
    (proves unknown public domains & forced overseas ALWAYS go PROXY even under CN IP, while native CN IPs go DIRECT)
  - Full 100% pure-ad regression + 4-category 168h upstream health guard
"""

from __future__ import annotations

import fnmatch
import ipaddress
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
POLICY_PATH = ROOT / "scripts" / "policy.json"
REPO_RAW_PREFIX = "https://raw.githubusercontent.com/ArunQuan/shadowrocket-rules-auto/main/"
UNIFIED_CONFIG = "lazy-dns-ad.conf"

LITE_FILES = [
    "DirectPriority.list",
    "Reject.list",
    "SteamDownloadCN.list",
    "ProxyPriority.list",
    "Global.list",
    "China.list",
]

HARD_MINIMUMS = {
    "mirrored_rulesets": 30,
    "adblock_rules": 500,
    "DirectPriority": 20,
    "Reject": 500,
    "SteamDownloadCN": 10,
    "ProxyPriority": 3_000,
    "Global": 10_000,
    "China": 50_000,
}

MAX_CONF_BYTES = 64 * 1024
MAX_FALLBACK_AGE_HOURS = 168.0
SHRINK_THRESHOLD_PCT = 25.0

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
    "domain-suffix,edgesuite.net",
    "domain-suffix,msecnd.net",
    "domain-suffix,s-msedge.net",
    "domain-suffix,cn",
    "domain-suffix,us-west-2.amazonaws.com",
    "domain-suffix,execute-api.us-east-1.amazonaws.com",
    "domain-suffix,execute-api.ap-southeast-1.amazonaws.com",
    "domain-suffix,s3-ap-southeast-1.amazonaws.com",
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


def check_ruleset_file(path: Path) -> list[str]:
    if not path.is_file():
        raise AssertionError(f"Missing ruleset file: {path}")
    active: list[str] = []
    for idx, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        s = raw.strip()
        if not s or s.startswith(("#", ";")):
            continue
        if FORBIDDEN_NOISE_RE.match(s):
            raise AssertionError(f"Noise rule not stripped in {path.name}:{idx}: {s}")
        if IPV4_KW_RE.match(s):
            raise AssertionError(f"Bogus IP-prefix DOMAIN-KEYWORD in {path.name}:{idx}: {s}")
        parts = [p.strip() for p in s.split("#", 1)[0].split(",")]
        if len(parts) < 2:
            raise AssertionError(f"Malformed rule in {path.name}:{idx}: {s}")
        if parts[0].upper() in ("DOMAIN", "DOMAIN-SUFFIX"):
            dom = parts[1].strip().lower()
            if IPV4_LITERAL_RE.match(dom):
                raise AssertionError(f"Bare IPv4 literal encoded as domain rule in {path.name}:{idx}: {s}")
            if "." not in dom and not (path.name == "DirectPriority.list" and dom in PRIVATE_LAN_TLDS):
                raise AssertionError(f"Bare TLD leaked into {path.name}:{idx}: {s}")
        if len(parts) >= 3 and parts[2].upper() in FORBIDDEN_POLICIES:
            raise AssertionError(f"External RULE-SET must NOT include policy column in {path.name}:{idx}: {s}")
        if s.upper().startswith("IP-CIDR,") and ":" in parts[1]:
            raise AssertionError(f"IPv6 CIDR tagged as IP-CIDR in {path.name}:{idx}: {s}")
        if IP_RULE_RE.match(s) and not has_no_resolve(s):
            raise AssertionError(f"IP rule missing no-resolve in {path.name}:{idx}: {s}")
        low = s.split("#", 1)[0].strip().lower()
        if low in FORBIDDEN_BROAD_RULES:
            raise AssertionError(f"Forbidden broad/hijacking rule leaked into {path.name}:{idx}: {s}")
        active.append(s)
    if len(active) < 2:
        raise AssertionError(f"Ruleset {path} has too few active rules: {len(active)}")
    return active


def check_lite_rulesets(policy: dict) -> list[str]:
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
                if dom in {d.lower() for d in policy["adblock"]["protected_exact"]}:
                    raise AssertionError(f"Reject.list:{idx} leaked protected domain: {s}")
            for req in ("doubleclick.net", "doubleclick.cn", "googleadsserving.cn", "iad.apple.com", "ad.iot.360.cn"):
                if req not in ad_set:
                    raise AssertionError(f"Reject.list missing required pure-ad domain: {req}")

    # DirectPriority must contain ONLY local LAN & private IPs (zero Apple/Microsoft/Steam!)
    dp_text = (lite_dir / "DirectPriority.list").read_text(encoding="utf-8").lower()
    for bad_dp in ("apple.com", "microsoft.com", "windowsupdate.com", "officecdn", "steamcontent", "steamchina", "playstation.net"):
        if bad_dp in dp_text:
            raise AssertionError(f"DirectPriority.list contains forbidden non-LAN entry: {bad_dp}")

    # SteamDownloadCN must contain ONLY exact DOMAIN rules matching policy.json (zero DOMAIN-SUFFIX!)
    sdl_active = [l.strip() for l in (lite_dir / "SteamDownloadCN.list").read_text(encoding="utf-8").splitlines() if l.strip() and not l.startswith("#")]
    expected_sdl = [f"DOMAIN,{x['host'].lower()}" for x in policy["steam_cn_download_hosts"]]
    if sdl_active != expected_sdl:
        raise AssertionError(f"SteamDownloadCN.list mismatch:\n  expected={expected_sdl}\n  actual={sdl_active}")

    # Zero cross-layer duplicates of non-domain rules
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

    # Zero shadowed/duplicate overseas entries in China.list (China.list sits AFTER ProxyPriority & Global,
    # so no China.list entry may be equal to or a subdomain of any ProxyPriority/Global suffix).
    ov_suffixes: set[str] = set()
    ov_exact: set[str] = set()
    for ov_file in ("ProxyPriority.list", "Global.list"):
        for ln in (lite_dir / ov_file).read_text(encoding="utf-8").splitlines():
            s = ln.strip()
            if not s or s.startswith(("#", ";")):
                continue
            rt, val = s.split(",", 1)[0].upper(), s.split(",", 1)[1].strip().lower()
            if rt == "DOMAIN-SUFFIX":
                ov_suffixes.add(val)
            elif rt == "DOMAIN":
                ov_exact.add(val)
    for ln in (lite_dir / "China.list").read_text(encoding="utf-8").splitlines():
        s = ln.strip()
        if not s or s.startswith(("#", ";")):
            continue
        rt, val = s.split(",", 1)[0].upper(), s.split(",", 1)[1].strip().lower()
        if rt not in ("DOMAIN", "DOMAIN-SUFFIX"):
            continue
        parts = val.split(".")
        if val in ov_exact or any(".".join(parts[i:]) in ov_suffixes for i in range(len(parts))):
            raise AssertionError(f"Shadowed overseas overlap: China.list contains {val} already covered by ProxyPriority/Global!")

    print(f"[PASS] rules/lite/ (6 Policy v1.0 tables verified policy-free, 0 bare .cn, 0 cross-layer dup, 0 shadowed overseas in China.list): {counts}")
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
        "direct-dns-server = 223.5.5.5,119.29.29.29",
        "proxy-dns-server = https://1.1.1.1/dns-query,https://8.8.8.8/dns-query",
        "fallback-dns-server = https://8.8.8.8/dns-query#proxy,https://1.1.1.1/dns-query#proxy",
        "dns-fallback-system = false",
        "dns-direct-system = false",
        "allow-dns-svcb = false",
        "hijack-dns = 8.8.8.8:53,8.8.4.4:53,1.1.1.1:53,1.0.0.1:53",
        "block-quic = all-proxy",
        "ipv6 = false",
        "100.64.0.0/10",
        "miwifi.com = server:system",
        "tplogin.cn = server:system",
        "router.asus.com = server:system",
        "*.lan = server:system",
        "*.home.arpa = server:system",
        "*.internal = server:system",
        "*.localdomain = server:system",
        "localhost = 127.0.0.1",
        "GEOIP,CN,DIRECT,no-resolve",
        "FINAL,PROXY,force-remote-dns",
    ):
        if snip not in text:
            raise AssertionError(f"{UNIFIED_CONFIG} missing directive: {snip}")

    active_lines = [l for l in text.splitlines() if l.strip() and not l.strip().startswith(("#", ";"))]
    active_text = "\n".join(active_lines)
    for bad in ("allow-dns-all = false", "[Proxy Group]", "url-test", "www.baidu.com", "captive.apple.com", "time.apple.com"):
        if bad in active_text:
            raise AssertionError(f"{UNIFIED_CONFIG} contains forbidden active directive: {bad}")
    for ln in active_lines:
        low = ln.lower()
        if ("skip-proxy" in low or "server:system" in low) and ("apple" in low or "icloud" in low):
            raise AssertionError(f"{UNIFIED_CONFIG} retains forbidden Apple bypass: {ln}")

    in_rule = False
    geoip_no_resolve = 0
    ruleset_order: list[tuple[str, str]] = []
    for idx, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if re.match(r"^\[Rule\]\s*$", s, re.I):
            in_rule = True
            continue
        if re.match(r"^\[[^\]]+\]\s*$", s):
            in_rule = False
            continue
        if not in_rule or not s or s.startswith(("#", ";")):
            continue
        m = RULESET_RE.match(s)
        if m:
            url, policy = m.group(1), m.group(2)
            if not url.startswith(REPO_RAW_PREFIX):
                raise AssertionError(f"{UNIFIED_CONFIG}:{idx} external RULE-SET: {url}")
            ruleset_order.append((url[len(REPO_RAW_PREFIX):], policy))
            continue
        if IP_RULE_RE.match(s):
            if not has_no_resolve(s):
                raise AssertionError(f"{UNIFIED_CONFIG}:{idx} IP/GEOIP rule missing no-resolve (would hijack unknown domains!): {s}")
            if s.upper() == "GEOIP,CN,DIRECT,NO-RESOLVE":
                geoip_no_resolve += 1

    expected_order = [
        ("rules/lite/DirectPriority.list", "DIRECT"),
        ("rules/lite/Reject.list", "REJECT"),
        ("rules/lite/SteamDownloadCN.list", "DIRECT"),
        ("rules/lite/ProxyPriority.list", "PROXY"),
        ("rules/lite/Global.list", "PROXY"),
        ("rules/lite/China.list", "DIRECT"),
    ]
    if ruleset_order != expected_order:
        raise AssertionError(f"{UNIFIED_CONFIG} RULE-SET order mismatch:\n  expected={expected_order}\n  actual={ruleset_order}")
    if geoip_no_resolve != 1:
        raise AssertionError(f"{UNIFIED_CONFIG} expected 1 GEOIP,CN,DIRECT,no-resolve, got {geoip_no_resolve}")

    print(f"[PASS] {UNIFIED_CONFIG}: {size_bytes / 1024:.1f}KB, rulesets=6 (Policy v1.0), GEOIP no-resolve=1, 0 Apple bypass, 0 groups")


class ConfigRouter:
    def __init__(self, fname: str) -> None:
        self.fname = fname
        text = (ROOT / fname).read_text(encoding="utf-8")
        in_rule = False
        self.compiled: list[tuple[str, str, str, str, bool]] = []
        for raw in text.splitlines():
            s = raw.strip()
            if re.match(r"^\[Rule\]\s*$", s, re.I):
                in_rule = True
                continue
            if re.match(r"^\[[^\]]+\]\s*$", s):
                in_rule = False
                continue
            if not in_rule or not s or s.startswith(("#", ";")):
                continue
            parts = [p.strip() for p in s.split(",")]
            rtype = parts[0].upper()
            nr = any(p.lower() == "no-resolve" for p in parts[2:])
            if rtype == "RULE-SET":
                url, policy = parts[1], parts[2]
                rel = url[len(REPO_RAW_PREFIX):]
                for ln in (ROOT / rel).read_text(encoding="utf-8").splitlines():
                    ls = ln.strip()
                    if not ls or ls.startswith(("#", ";")):
                        continue
                    lp = [x.strip() for x in ls.split(",")]
                    lnr = any(x.lower() == "no-resolve" for x in lp[2:])
                    self.compiled.append((lp[0].upper(), lp[1].lower(), policy, rel, lnr))
            elif rtype == "FINAL":
                self.compiled.append(("FINAL", "*", parts[1], fname, False))
            elif rtype == "GEOIP":
                self.compiled.append(("GEOIP", parts[1].upper(), parts[2], fname, nr))
            elif len(parts) >= 3:
                self.compiled.append((rtype, parts[1].lower(), parts[2], fname, nr))

    def eval_one(self, target: str, fake_geoip: str | None = None) -> tuple[str, str]:
        ip_obj = None
        dom = ""
        try:
            ip_obj = ipaddress.ip_address(target)
        except ValueError:
            dom = target.lower().strip(".")
        for rtype, val, policy, src, no_resolve in self.compiled:
            if ip_obj is None:
                if rtype == "DOMAIN" and dom == val:
                    return policy, src
                if rtype == "DOMAIN-SUFFIX" and (dom == val or dom.endswith("." + val)):
                    return policy, src
                if rtype == "DOMAIN-KEYWORD" and val in dom:
                    return policy, src
                if rtype == "DOMAIN-WILDCARD" and fnmatch.fnmatchcase(dom, val):
                    return policy, src
                # GEOIP with no-resolve MUST NOT match domain requests (skips to FINAL,PROXY)!
                if rtype == "GEOIP" and (not no_resolve) and fake_geoip and fake_geoip.upper() == val:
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
    last_ok = cur.get("last_success_at", "unknown")
    if age_hours > MAX_FALLBACK_AGE_HOURS:
        raise AssertionError(f"Upstream lazy.conf fallback exceeded 168h (age={age_hours}h, last_ok={last_ok})!")
    if ad_hours > MAX_FALLBACK_AGE_HOURS:
        raise AssertionError(f"AWAvenue adblock cache fallback exceeded 168h (age={ad_hours}h)!")
    for fn, meta in (cur.get("mirrored_fallback_files") or {}).items():
        f_age = float(meta.get("fallback_age_hours", 0.0))
        if f_age > MAX_FALLBACK_AGE_HOURS:
            raise AssertionError(f"Mirrored ruleset {fn} fallback exceeded 168h (age={f_age}h)!")
    for fn, meta in (cur.get("supplement_fallback_files") or {}).items():
        s_age = float(meta.get("fallback_age_hours", 0.0))
        if s_age > MAX_FALLBACK_AGE_HOURS:
            raise AssertionError(f"Supplement source {fn} fallback exceeded 168h (age={s_age}h)!")
    print(
        f"[OK] Upstream health clean (last_success_at={last_ok}, lazy_age={age_hours}h, adblock_age={ad_hours}h, "
        f"mirror_fb={len(cur.get('mirrored_fallback_files') or {})}, supp_fb={len(cur.get('supplement_fallback_files') or {})})."
    )


def check_shrinkage() -> None:
    cur = json.loads((ROOT / "manifest.json").read_text(encoding="utf-8"))
    cur_flat = {
        "mirrored_rulesets": int(cur.get("mirrored_rulesets", 0)),
        "adblock_rules": int(cur.get("adblock_rules", 0)),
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
    policy = json.loads(POLICY_PATH.read_text(encoding="utf-8"))
    ad_domains = check_lite_rulesets(policy)
    check_unified_config()

    router = ConfigRouter(UNIFIED_CONFIG)
    policy_map = {"direct": "DIRECT", "proxy": "PROXY", "block": "REJECT"}

    # 1. Shared Policy v1.0 expectations tested under BOTH US and CN simulated GeoIP
    exp_doc = json.loads((ROOT / "scripts" / "core_expectations.json").read_text(encoding="utf-8"))
    for geo in ("US", "CN"):
        cases = [(c["host"], geo, policy_map[c["expected"]]) for c in exp_doc["cases"]]
        router.assert_cases(cases, f"shared Policy v1.0 expectations (geo={geo}, {len(cases)})")

    # 2. Native raw IPs + anti-overmatch boundary checks
    extra_cases: list[tuple[str, str | None, str]] = [
        ("fc00::1", None, "DIRECT"),
        ("110.242.68.66", "CN", "DIRECT"),
        ("8.8.8.8", "US", "PROXY"),
        ("17.0.0.1", "CN", "PROXY"),
        ("unlisted-cn-domain.unlisted-test-99173.com", "CN", "PROXY"),
        ("unlisted-cn-domain.unlisted-test-99173.cn", "CN", "PROXY"),
        ("random-cn-site.akadns.net", "CN", "PROXY"),
        ("export.sporn.com", "CN", "PROXY"),
        ("my-spotify-blog.cn", "CN", "PROXY"),
        ("random-shared.msecnd.net", "CN", "PROXY"),
        ("random-shared.s-msedge.net", "CN", "PROXY"),
        ("hellogithub.com", "CN", "DIRECT"),
        ("foo.hellogithub.com", "CN", "DIRECT"),
        ("aws.amazon.com.cn", "CN", "PROXY"),
    ]
    router.assert_cases(extra_cases, f"native IP & Policy v1.0 boundary anchors ({len(extra_cases)})")

    # 3. Full 100% pure-ad regression
    router.assert_cases([(d, "CN", "REJECT") for d in ad_domains], f"FULL pure-ad regression ({len(ad_domains)})")

    check_upstream_health()
    check_shrinkage()
    print("[ALL PASS] v5.0 Unified (Policy v1.0, 6 Lite tables, 0 Apple bypass, 0 DNS overlap, 100% ad & 168h guard) passed.")


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print(f"[FAIL] {e}", file=sys.stderr)
        sys.exit(1)
