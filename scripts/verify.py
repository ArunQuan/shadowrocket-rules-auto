#!/usr/bin/env python3
"""Strict post-build audit for v4.2 Lite Shadowrocket configs:
OOM guard, Lite 5-table / 4-table verification, 8 shared CDN cleanups, full 640/640 pure-ad regression,
4-config cross-consistency routing simulation (including DOMAIN-WILDCARD), and UTC-hour fallback health check.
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

CONFIGS = [
    ("lazy-dns.conf", False, False),
    ("lazy-dns-ad.conf", False, True),
    ("lazy-dns-group.conf", True, False),
    ("lazy-dns-group-ad.conf", True, True),
]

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
    "China": 50_000,
    "Global": 10_000,
    "Apple": 500,
    "AI": 50,
}

MAX_CONF_BYTES = 128 * 1024
MAX_FALLBACK_AGE_HOURS = 168.0  # 7 real calendar days

# Protected e-commerce, payment, captcha, CDN & analytics domains that MUST NEVER be blocked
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

SHRINK_THRESHOLD_PCT = 25.0

RULESET_RE = re.compile(r"^RULE-SET,(https://[^,\s]+),([^,\s]+)")
IP_RULE_RE = re.compile(r"^(IP-CIDR|IP-CIDR6|IP6-CIDR|IP-ASN|GEOIP),", re.I)
FORBIDDEN_NOISE_RE = re.compile(r"^(USER-AGENT|URL-REGEX|PROCESS-NAME),", re.I)
IPV4_KW_RE = re.compile(r"^DOMAIN-KEYWORD,\d{1,3}\.\d{1,3}\.\d{1,3}\.$", re.I)
FORBIDDEN_POLICIES = {"DIRECT", "PROXY", "REJECT"}


def has_no_resolve(rule_line: str) -> bool:
    code = rule_line.split("#", 1)[0].strip()
    parts = [p.strip().lower() for p in code.split(",")]
    return "no-resolve" in parts[2:]


def check_ruleset_file(path: Path, *, forbid_policy_column: bool = True) -> int:
    if not path.is_file():
        raise AssertionError(f"Missing ruleset file: {path}")
    lines = path.read_text(encoding="utf-8").splitlines()
    count = 0
    for idx, raw in enumerate(lines, 1):
        s = raw.strip()
        if not s or s.startswith("#") or s.startswith(";"):
            continue
        count += 1
        if FORBIDDEN_NOISE_RE.match(s):
            raise AssertionError(f"MITM-only/noise rule not stripped in {path.name}:{idx}: {s}")
        if IPV4_KW_RE.match(s):
            raise AssertionError(f"Bogus IP-prefix DOMAIN-KEYWORD not converted in {path.name}:{idx}: {s}")
        parts = [p.strip() for p in s.split("#", 1)[0].split(",")]
        if len(parts) < 2:
            raise AssertionError(f"Malformed rule in {path.name}:{idx}: {s}")
        if forbid_policy_column and len(parts) >= 3 and parts[2].upper() in FORBIDDEN_POLICIES:
            raise AssertionError(f"External RULE-SET must NOT include policy column in {path.name}:{idx}: {s}")
        if s.upper().startswith("IP-CIDR,") and ":" in parts[1]:
            raise AssertionError(f"IPv6 CIDR tagged as IP-CIDR in {path.name}:{idx}: {s}")
        if IP_RULE_RE.match(s) and not has_no_resolve(s):
            raise AssertionError(f"IP rule missing no-resolve in {path.name}:{idx}: {s}")
    if count < 2:
        raise AssertionError(f"Ruleset {path} has unexpectedly few active rules: {count}")
    return count


def check_lite_rulesets() -> dict[str, int]:
    lite_dir = ROOT / "rules" / "lite"
    counts: dict[str, int] = {}
    for fname in LITE_FILES:
        c = check_ruleset_file(lite_dir / fname, forbid_policy_column=True)
        counts[fname] = c
    assert counts["DirectPriority.list"] >= 50, f"Lite DirectPriority.list too small: {counts['DirectPriority.list']}"
    assert counts["Reject.list"] >= HARD_MINIMUMS["adblock_rules"], f"Lite Reject.list too small: {counts['Reject.list']}"
    assert counts["ProxyPriority.list"] >= 1000, f"Lite ProxyPriority.list too small: {counts['ProxyPriority.list']}"
    assert counts["China.list"] >= 5000, f"Lite China.list too small: {counts['China.list']}"
    assert counts["Global.list"] >= 5000, f"Lite Global.list too small: {counts['Global.list']}"
    print(f"[PASS] rules/lite/ (5 merged tables verified policy-free + no-resolve): {counts}")
    return counts


def check_adblock_ruleset() -> list[str]:
    ad_path = ROOT / "rules" / "AdBlockStrict.list"
    check_ruleset_file(ad_path)
    lines = [
        l.strip()
        for l in ad_path.read_text(encoding="utf-8").splitlines()
        if l.strip() and not l.strip().startswith("#") and not l.strip().startswith(";")
    ]
    if len(lines) < HARD_MINIMUMS["adblock_rules"]:
        raise AssertionError(f"AdBlockStrict.list too small: {len(lines)}")
    if len(lines) > 3_000:
        raise AssertionError(f"AdBlockStrict.list unexpectedly bloated (precision/OOM risk): {len(lines)}")

    domains: list[str] = []
    domain_set: set[str] = set()
    for idx, s in enumerate(lines, 1):
        parts = [p.strip() for p in s.split(",")]
        if len(parts) < 2:
            raise AssertionError(f"Malformed rule in AdBlockStrict.list:{idx}: {s}")
        dom = parts[1].lower().strip(".")
        domains.append(dom)
        domain_set.add(dom)
        if dom in FORBIDDEN_PROTECTED_REJECTS:
            raise AssertionError(f"AdBlockStrict.list:{idx} leaked protected business/CDN domain: {s}")

    for req_ad in REQUIRED_STRICT_REJECTS:
        if req_ad not in domain_set:
            raise AssertionError(f"AdBlockStrict.list missing required pure-ad domain: {req_ad}")

    lite_reject = [
        l.strip()
        for l in (ROOT / "rules" / "lite" / "Reject.list").read_text(encoding="utf-8").splitlines()
        if l.strip() and not l.strip().startswith("#") and not l.strip().startswith(";")
    ]
    if lite_reject != lines:
        raise AssertionError("rules/lite/Reject.list diverged from rules/AdBlockStrict.list!")

    print(f"[PASS] rules/AdBlockStrict.list & rules/lite/Reject.list: {len(lines)} surgical pure-ad rules ({ad_path.stat().st_size / 1024:.1f}KB)")
    return domains


def check_config(fname: str, expect_groups: bool, expect_ads: bool) -> None:
    path = ROOT / fname
    if not path.is_file():
        raise AssertionError(f"Missing output config: {fname}")
    size_bytes = path.stat().st_size
    if size_bytes > MAX_CONF_BYTES:
        raise AssertionError(f"{fname} exceeds OOM-safe size limit ({size_bytes} > {MAX_CONF_BYTES} bytes)")

    text = path.read_text(encoding="utf-8")

    required_snippets = [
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
    ]
    for snip in required_snippets:
        if snip not in text:
            raise AssertionError(f"{fname} missing required hardening directive: {snip}")

    forbidden_snippets = [
        "*.apple.com = server:system",
        "*.icloud.com = server:system",
        "fallback-dns-server = https://dns.alidns.com",
        "tolerance=0",
        "www.baidu.com",
        "SteamCN.list,PROXY",
        "SteamCN.list,游戏平台",
    ]
    for bad in forbidden_snippets:
        if bad in text:
            raise AssertionError(f"{fname} regressed forbidden snippet: {bad}")

    if expect_groups:
        for grp_marker in (
            "苹果海外 =",
            "苹果服务 = select,PROXY,",
            "tolerance=50",
            "San Jose",
            "家宽",
            "HKG",
            "NRT",
        ):
            if grp_marker not in text:
                raise AssertionError(f"{fname} missing enhanced proxy-group marker: {grp_marker}")

    in_rule = False
    in_pg = False
    bare_geoip_count = 0
    ruleset_order: list[tuple[str, str]] = []
    pg_count = 0

    for idx, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if re.match(r"^\[Rule\]\s*$", s, re.I):
            in_rule, in_pg = True, False
            continue
        if re.match(r"^\[Proxy Group\]\s*$", s, re.I):
            in_rule, in_pg = False, True
            continue
        if re.match(r"^\[[^\]]+\]\s*$", s):
            in_rule = in_pg = False
            continue
        if not s or s.startswith("#") or s.startswith(";"):
            continue

        if in_pg and "=" in s:
            pg_count += 1

        if in_rule:
            m = RULESET_RE.match(s)
            if m:
                url, policy = m.group(1), m.group(2)
                if not url.startswith(REPO_RAW_PREFIX):
                    raise AssertionError(f"{fname}:{idx} references external RULE-SET: {url}")
                rel = url[len(REPO_RAW_PREFIX):]
                check_ruleset_file(ROOT / rel)
                ruleset_order.append((rel, policy))
                continue
            if IP_RULE_RE.match(s):
                if s.upper() == "GEOIP,CN,DIRECT":
                    bare_geoip_count += 1
                elif not has_no_resolve(s):
                    raise AssertionError(f"{fname}:{idx} unguarded IP rule: {s}")

    if bare_geoip_count != 1:
        raise AssertionError(f"{fname} expected exactly 1 bare GEOIP,CN,DIRECT, got {bare_geoip_count}")

    if not expect_groups:
        if pg_count > 0:
            raise AssertionError(f"{fname} (Lite) must have 0 proxy groups, got {pg_count}")
        if "url-test" in text:
            raise AssertionError(f"{fname} (Lite) must not contain background url-test groups")
        expected_lite = (
            [
                ("rules/lite/DirectPriority.list", "DIRECT"),
                ("rules/lite/Reject.list", "REJECT"),
                ("rules/lite/ProxyPriority.list", "PROXY"),
                ("rules/lite/China.list", "DIRECT"),
                ("rules/lite/Global.list", "PROXY"),
            ]
            if expect_ads
            else [
                ("rules/lite/DirectPriority.list", "DIRECT"),
                ("rules/lite/ProxyPriority.list", "PROXY"),
                ("rules/lite/China.list", "DIRECT"),
                ("rules/lite/Global.list", "PROXY"),
            ]
        )
        if ruleset_order != expected_lite:
            raise AssertionError(f"{fname} Lite RULE-SET layout mismatch:\n  expected={expected_lite}\n  actual={ruleset_order}")
    else:
        names = [Path(rel).name for rel, _ in ruleset_order]
        policies = {Path(rel).name: pol for rel, pol in ruleset_order}
        if len(ruleset_order) < 20:
            raise AssertionError(f"{fname} has too few RULE-SET entries: {len(ruleset_order)}")
        if pg_count < 6:
            raise AssertionError(f"{fname} expected proxy groups, got {pg_count}")

        assert names[0] == "Lan.list", f"{fname}: Lan.list must be first RULE-SET, got {names[0]}"
        assert policies.get("SteamCN.list") == "DIRECT", f"{fname}: SteamCN.list must be DIRECT"
        assert policies.get("MicrosoftCN.list") == "DIRECT", f"{fname}: MicrosoftCN.list must be DIRECT"
        assert names.index("SteamCN.list") < names.index("Steam.list"), f"{fname}: SteamCN must precede Steam"
        assert names.index("MicrosoftCN.list") < names.index("Microsoft.list"), f"{fname}: MicrosoftCN must precede Microsoft"
        assert names.index("AppleOverseas.list") < names.index("Apple.list"), f"{fname}: AppleOverseas must precede Apple"
        assert names.index("Apple.list") < names.index("China.list"), f"{fname}: Apple.list must precede China.list so all Apple servers go proxy"
        assert names.index("TikTok.list") < names.index("China.list"), f"{fname}: TikTok must precede China"
        assert names.index("TikTok.list") < names.index("Microsoft.list"), f"{fname}: TikTok must precede Microsoft"
        assert names.index("China.list") < names.index("Game.list"), f"{fname}: China must precede Game.list"
        assert names.index("China.list") < names.index("Global.list"), f"{fname}: China must precede Global"

        if expect_ads:
            assert policies.get("AdBlockStrict.list") == "REJECT", f"{fname}: AdBlockStrict.list must use REJECT"
            assert names.index("Lan.list") < names.index("AdBlockStrict.list") < names.index("China.list")
            assert names.index("AdBlockStrict.list") < names.index("Google.list")
        else:
            assert "AdBlockStrict.list" not in policies, f"{fname}: base edition should not include AdBlockStrict.list"

    print(
        f"[PASS] {fname}: {size_bytes / 1024:.1f}KB, rulesets={len(ruleset_order)}, "
        f"groups={pg_count}, adblock_ruleset={expect_ads}"
    )


class ConfigRouter:
    """Fast Shadowrocket top-down rule evaluator (supports DOMAIN, DOMAIN-SUFFIX, DOMAIN-KEYWORD, DOMAIN-WILDCARD, IP-CIDR/6, GEOIP, FINAL)."""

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

    def assert_cases(self, cases: list[tuple[str, str | None, str]], label: str = "anchors") -> None:
        failures: list[str] = []
        for target, geo, expected in cases:
            actual, src = self.eval_one(target, geo)
            if actual != expected:
                failures.append(f"  {target} (geo={geo}): expected={expected}, actual={actual} via {src}")
        if failures:
            raise AssertionError(f"Routing {label} failed for {self.fname} ({len(failures)} failures):\n" + "\n".join(failures[:25]))
        print(f"[PASS] {self.fname}: {label} passed {len(cases)}/{len(cases)}")


def check_shrinkage() -> None:
    cur_path = ROOT / "manifest.json"
    if not cur_path.is_file():
        raise AssertionError("Missing manifest.json")
    cur = json.loads(cur_path.read_text(encoding="utf-8"))
    cur_flat: dict[str, int] = {
        "mirrored_rulesets": int(cur.get("mirrored_rulesets", 0)),
        "adblock_rules": int(cur.get("adblock_rules", 0)),
    }
    for k, v in (cur.get("core_ruleset_counts") or {}).items():
        cur_flat[k] = int(v)

    for key, floor in HARD_MINIMUMS.items():
        val = cur_flat.get(key, 0)
        if val < floor:
            raise AssertionError(f"Hard minimum violated for {key}: {val} < {floor}")
        print(f"[OK] floor {key}: {val} >= {floor}")

    prev_path = ROOT / "tmp" / "prev_manifest.json"
    if not prev_path.is_file():
        print("[INFO] No previous manifest snapshot; skipping relative shrinkage comparison.")
        return

    prev = json.loads(prev_path.read_text(encoding="utf-8"))
    same_schema = prev.get("schema_version") == cur.get("schema_version")
    if not same_schema:
        print(
            f"[INFO] schema_version changed ({prev.get('schema_version')} -> {cur.get('schema_version')}); "
            "skipping cross-schema relative delta check."
        )
        return

    prev_flat: dict[str, int] = {
        "mirrored_rulesets": int(prev.get("mirrored_rulesets", 0)),
        "adblock_rules": int(prev.get("adblock_rules", 0)),
    }
    for k, v in (prev.get("core_ruleset_counts") or {}).items():
        prev_flat[k] = int(v)

    for key, prev_val in prev_flat.items():
        if prev_val <= 0 or key not in cur_flat:
            continue
        cur_val = cur_flat[key]
        shrink_pct = (prev_val - cur_val) / prev_val * 100.0
        if shrink_pct > SHRINK_THRESHOLD_PCT:
            raise AssertionError(
                f"Upstream shrinkage alert for {key}: {prev_val} -> {cur_val} (-{shrink_pct:.1f}% > {SHRINK_THRESHOLD_PCT}%)"
            )
        delta_pct = (cur_val - prev_val) / prev_val * 100.0
        print(f"[OK] delta {key}: {prev_val} -> {cur_val} ({delta_pct:+.1f}%)")


def check_upstream_health(cur: dict | None = None) -> None:
    """Enforce real UTC calendar-hour fallback window (168h = 7 days), NOT run count."""
    if cur is None:
        cur = json.loads((ROOT / "manifest.json").read_text(encoding="utf-8"))
    age_hours = float(cur.get("fallback_age_hours", 0.0))
    streak = int(cur.get("consecutive_failures", cur.get("upstream_fallback_streak", 0)))
    last_ok = cur.get("last_success_at", cur.get("upstream_last_ok_utc", "unknown"))
    if age_hours > MAX_FALLBACK_AGE_HOURS:
        raise AssertionError(
            f"Upstream fallback exceeded {MAX_FALLBACK_AGE_HOURS:.0f}h real UTC window "
            f"(fallback_age_hours={age_hours}, consecutive_failures={streak}, last_success_at={last_ok})!"
        )
    file_fbs = cur.get("mirrored_fallback_files") or {}
    for fn, meta in file_fbs.items():
        f_age = float(meta.get("fallback_age_hours", 0.0))
        if f_age > MAX_FALLBACK_AGE_HOURS:
            raise AssertionError(
                f"Mirrored ruleset {fn} fallback exceeded {MAX_FALLBACK_AGE_HOURS:.0f}h "
                f"(fallback_age_hours={f_age}, meta={meta})!"
            )
    if age_hours > 0 or file_fbs:
        print(
            f"[WARN] Upstream fallback active within 168h grace window "
            f"(age={age_hours}h, streak={streak}, file_fallbacks={len(file_fbs)}, last_ok={last_ok})."
        )
    else:
        print(f"[OK] Upstream health clean (last_success_at={last_ok}, fallback_age_hours=0.0, mirrored_fallbacks=0).")


def _active_lines(fname: str) -> list[str]:
    return [
        l.strip().lower()
        for l in (ROOT / "rules" / fname).read_text(encoding="utf-8").splitlines()
        if l.strip() and not l.strip().startswith("#") and not l.strip().startswith(";")
    ]


def check_shared_cdn_and_tiktok_hygiene() -> None:
    """Verify all 8 shared CDN/infra cleanups and TikTok CN/IDE hygiene."""
    expectations = [
        ("AI.list", ("DOMAIN-SUFFIX,challenges.cloudflare.com", "DOMAIN,challenges.cloudflare.com")),
        ("Netflix.list", ("DOMAIN-SUFFIX,us-west-2.amazonaws.com", "DOMAIN-SUFFIX,onetrust.com", "DOMAIN-SUFFIX,cookielaw.org")),
        ("Disney.list", ("DOMAIN-SUFFIX,execute-api.us-east-1.amazonaws.com",)),
        (
            "HBO.list",
            (
                "DOMAIN-SUFFIX,execute-api.us-east-1.amazonaws.com",
                "DOMAIN-SUFFIX,execute-api.ap-southeast-1.amazonaws.com",
                "DOMAIN-SUFFIX,s3-ap-southeast-1.amazonaws.com",
            ),
        ),
        ("Microsoft.list", ("DOMAIN-SUFFIX,edgesuite.net", "DOMAIN,edgesuite.net")),
        ("Apple.list", ("DOMAIN-SUFFIX,digicert.com", "DOMAIN-SUFFIX,digicert.cn", "DOMAIN-SUFFIX,crashlytics.com", "DOMAIN-SUFFIX,dispatcher.is.autonavi.com")),
        (
            "Amazon.list",
            (
                "DOMAIN-SUFFIX,amazonaws.com",
                "DOMAIN-SUFFIX,amazonaws.com.cn",
                "DOMAIN-SUFFIX,amazonaws.cn",
                "DOMAIN-SUFFIX,amazonaws-china.com",
                "DOMAIN-SUFFIX,cloudfront.net",
                "DOMAIN-SUFFIX,cloudfront.cn",
                "DOMAIN-SUFFIX,cloudfront-cn.net",
                "DOMAIN-SUFFIX,amazon.cn",
                "DOMAIN-WILDCARD,amazonaws.*",
                "DOMAIN-WILDCARD,amazon.*",
            ),
        ),
    ]
    for fname, forbidden in expectations:
        lines = set(_active_lines(fname))
        for bad in forbidden:
            if bad.lower() in lines:
                raise AssertionError(f"{fname} still contains stripped shared CDN/infra rule: {bad}")

    tt_lines = _active_lines("TikTok.list")
    for bad in ("snssdk.com", "ibytedtos.com", "bytedapm.com", "marscode.com", "trae.ai"):
        if any(l.endswith(f",{bad}") or l.endswith(f".{bad}") for l in tt_lines):
            raise AssertionError(f"TikTok.list still contains non-TikTok domain: {bad}")
    print("[OK] All 8 shared CDN/infra cleanups & TikTok hygiene audit passed.")


def main() -> None:
    check_lite_rulesets()
    all_ad_domains = check_adblock_ruleset()
    check_shared_cdn_and_tiktok_hygiene()
    for fname, exp_grp, exp_ad in CONFIGS:
        check_config(fname, exp_grp, exp_ad)

    # 1. Grouped ad-block edition: verifies per-group routing + shared CDN isolation
    grp_ad = ConfigRouter("lazy-dns-group-ad.conf")
    grp_ad.assert_cases(
        [
            ("192.168.1.1", None, "DIRECT"),
            ("100.64.0.1", None, "DIRECT"),
            ("router.asus.com", None, "DIRECT"),
            ("dl.steam.clngaa.com", None, "DIRECT"),
            ("steamcontent.com", None, "DIRECT"),
            ("windowsupdate.com", None, "DIRECT"),
            ("msftconnecttest.com", None, "DIRECT"),
            ("officecdn.microsoft.com", None, "DIRECT"),
            ("officecdnmac.microsoft.com", None, "DIRECT"),
            # Pure ads
            ("ad.12306.cn", None, "REJECT"),
            ("ad.qq.com", None, "REJECT"),
            ("c2.gdt.qq.com", None, "REJECT"),
            ("ads-img-al.xhscdn.com", None, "REJECT"),
            ("pos.baidu.com", None, "REJECT"),
            ("ad.iot.360.cn", None, "REJECT"),
            ("doubleclick.net", None, "REJECT"),
            ("pagead2.googlesyndication.com", None, "REJECT"),
            ("googleadservices.com", None, "REJECT"),
            ("cdn.taboola.com", None, "REJECT"),
            ("widgets.outbrain.com", None, "REJECT"),
            # Protected e-commerce, image CDNs & CN sites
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
            ("www.futunn.com", None, "DIRECT"),
            ("api.snssdk.com", None, "DIRECT"),
            ("biligame.com", None, "哔哩哔哩"),
            ("17173.com", None, "DIRECT"),
            # Apple ALL-PROXY (global + CN domains)
            ("appleid.apple.com", None, "苹果海外"),
            ("idmsa.apple.com", None, "苹果海外"),
            ("buy.itunes.apple.com", None, "苹果海外"),
            ("tv.apple.com", None, "苹果海外"),
            ("guzzoni.apple.com", None, "苹果海外"),
            ("apple-relay.apple.com", None, "苹果海外"),
            ("podcasts.apple.com", None, "苹果海外"),
            ("apps.apple.com", None, "苹果服务"),
            ("swscan.apple.com", None, "苹果服务"),
            ("mzstatic.com", None, "苹果服务"),
            ("www.apple.com.cn", None, "苹果服务"),
            ("apple.cn", None, "苹果服务"),
            ("www.icloud.com.cn", None, "苹果服务"),
            ("icloud-content.com.cn", None, "苹果服务"),
            ("apple.com.cdn20.com", None, "苹果服务"),
            # TikTok full consistency
            ("www.tiktok.com", None, "TikTok"),
            ("tiktokd.net", None, "TikTok"),
            ("tiktokd.org", None, "TikTok"),
            ("tiktokrow-cdn.com", None, "TikTok"),
            ("tik-tokapi.com", None, "TikTok"),
            ("ttwebview.com", None, "TikTok"),
            ("tiktokcdn.com.edgesuite.net", None, "TikTok"),
            # All 8 cleaned shared CDN / infrastructure domains MUST NOT hijack into dedicated groups
            ("challenges.cloudflare.com", None, "PROXY"),
            ("cdn.onetrust.com", None, "PROXY"),
            ("cdn.cookielaw.org", None, "PROXY"),
            ("foo.execute-api.us-east-1.amazonaws.com", None, "PROXY"),
            ("foo.execute-api.ap-southeast-1.amazonaws.com", None, "PROXY"),
            ("foo.s3-ap-southeast-1.amazonaws.com", None, "PROXY"),
            ("ocsp.digicert.com", None, "PROXY"),
            ("ocsp.digicert.cn", None, "DIRECT"),
            ("firebase.crashlytics.com", None, "谷歌服务"),
            ("dispatcher.is.autonavi.com", None, "DIRECT"),
            ("www.amazon.cn", None, "DIRECT"),
            ("amazon.cn", None, "DIRECT"),
            ("www.amazon.com", None, "Amazon"),
            ("amazonaws.com.cn", None, "DIRECT"),
            ("github-production-release-asset-2e65be.s3.amazonaws.com", None, "PROXY"),
            ("notary-submissions-prod.s3-accelerate.amazonaws.com", None, "苹果服务"),
            ("s3.us-west-2.amazonaws.com", None, "PROXY"),
            ("random-site.edgesuite.net", None, "PROXY"),
            # Overseas services & checkout/analytics
            ("static.cloudflareinsights.com", None, "PROXY"),
            ("collector.github.com", None, "PROXY"),
            ("www.googletagmanager.com", None, "谷歌服务"),
            ("www.google-analytics.com", None, "谷歌服务"),
            ("api.stripe.com", None, "PROXY"),
            ("www.paypal.com", None, "PayPal"),
            ("chatgpt.com", None, "AI"),
            ("claude.ai", None, "AI"),
            ("gemini.google.com", None, "AI"),
            ("cursor.com", None, "AI"),
            ("trae.ai", None, "AI"),
            ("www.youtube.com", None, "YouTube"),
            ("github.com", None, "PROXY"),
            ("steamcommunity.com", None, "游戏平台"),
            ("store.steampowered.com", None, "游戏平台"),
            ("epicgames.com", None, "游戏平台"),
            ("www.bilibili.com", None, "哔哩哔哩"),
            ("www.google.com", None, "谷歌服务"),
            ("www.google.cn", None, "谷歌服务"),
            ("onedrive.live.com", None, "微软服务"),
            ("login.microsoftonline.com", None, "微软服务"),
            ("unlisted-cn-cdn.unlisted-test-99173.com", "CN", "DIRECT"),
            ("unlisted-us-site.unlisted-test-99173.com", "US", "PROXY"),
        ],
        "grouped-ad anchors",
    )

    # 2. PRIMARY Lite 5-table edition (lazy-dns-ad.conf): full consistency check
    lite_ad = ConfigRouter("lazy-dns-ad.conf")
    lite_ad_cases: list[tuple[str, str | None, str]] = [
        ("192.168.1.1", None, "DIRECT"),
        ("100.64.0.1", None, "DIRECT"),
        ("fc00::1", None, "DIRECT"),
        ("router.asus.com", None, "DIRECT"),
        ("dl.steam.clngaa.com", None, "DIRECT"),
        ("steamcontent.com", None, "DIRECT"),
        ("windowsupdate.com", None, "DIRECT"),
        ("officecdnmac.microsoft.com", None, "DIRECT"),
        ("ad.12306.cn", None, "REJECT"),
        ("ad.qq.com", None, "REJECT"),
        ("ad.iot.360.cn", None, "REJECT"),
        ("doubleclick.net", None, "REJECT"),
        ("pagead2.googlesyndication.com", None, "REJECT"),
        ("img2.360buyimg.com", None, "DIRECT"),
        ("mapi.m.jd.com", None, "DIRECT"),
        ("hybrid.miniapp.taobao.com", None, "DIRECT"),
        ("p3-sign.douyinpic.com", None, "DIRECT"),
        ("sf1-cdn-tos.ibytedtos.com", None, "DIRECT"),
        ("www.baidu.com", None, "DIRECT"),
        ("www.gov.cn", None, "DIRECT"),
        ("www.12306.cn", None, "DIRECT"),
        ("biligame.com", None, "DIRECT"),
        ("17173.com", None, "DIRECT"),
        ("amazon.cn", None, "DIRECT"),
        ("www.amazon.cn", None, "DIRECT"),
        ("ocsp.digicert.cn", None, "DIRECT"),
        ("dispatcher.is.autonavi.com", None, "DIRECT"),
        ("amazonaws.com.cn", None, "DIRECT"),
        ("appleid.apple.com", None, "PROXY"),
        ("buy.itunes.apple.com", None, "PROXY"),
        ("tv.apple.com", None, "PROXY"),
        ("apps.apple.com", None, "PROXY"),
        ("swscan.apple.com", None, "PROXY"),
        ("mzstatic.com", None, "PROXY"),
        ("www.apple.com.cn", None, "PROXY"),
        ("apple.cn", None, "PROXY"),
        ("www.icloud.com.cn", None, "PROXY"),
        ("icloud-content.com.cn", None, "PROXY"),
        ("apple.com.cdn20.com", None, "PROXY"),
        ("www.tiktok.com", None, "PROXY"),
        ("tiktokd.net", None, "PROXY"),
        ("tik-tokapi.com", None, "PROXY"),
        ("tiktokrow-cdn.com", None, "PROXY"),
        ("ttwebview.com", None, "PROXY"),
        ("tiktokcdn.com.edgesuite.net", None, "PROXY"),
        ("challenges.cloudflare.com", None, "PROXY"),
        ("cdn.onetrust.com", None, "PROXY"),
        ("ocsp.digicert.com", None, "PROXY"),
        ("www.google.com", None, "PROXY"),
        ("www.google.cn", None, "PROXY"),
        ("chatgpt.com", None, "PROXY"),
        ("claude.ai", None, "PROXY"),
        ("github.com", None, "PROXY"),
        ("login.microsoftonline.com", None, "PROXY"),
        ("api.stripe.com", None, "PROXY"),
        ("www.paypal.com", None, "PROXY"),
        ("unlisted-cn-cdn.unlisted-test-99173.com", "CN", "DIRECT"),
        ("unlisted-us-site.unlisted-test-99173.com", "US", "PROXY"),
    ]
    lite_ad.assert_cases(lite_ad_cases, "Lite 5-table ad anchors")

    # 3. Lite 4-table base edition (lazy-dns.conf): verify ad domains still route cleanly (foreign->PROXY, CN->DIRECT)
    lite_base = ConfigRouter("lazy-dns.conf")
    lite_base.assert_cases(
        [
            ("192.168.1.1", None, "DIRECT"),
            ("dl.steam.clngaa.com", None, "DIRECT"),
            ("windowsupdate.com", None, "DIRECT"),
            ("appleid.apple.com", None, "PROXY"),
            ("apps.apple.com", None, "PROXY"),
            ("www.apple.com.cn", None, "PROXY"),
            ("www.icloud.com.cn", None, "PROXY"),
            ("tiktokd.net", None, "PROXY"),
            ("tik-tokapi.com", None, "PROXY"),
            ("biligame.com", None, "DIRECT"),
            ("amazon.cn", None, "DIRECT"),
            ("doubleclick.net", None, "PROXY"),
            ("ad.12306.cn", None, "DIRECT"),
            ("www.google.cn", None, "PROXY"),
            ("p3-sign.douyinpic.com", None, "DIRECT"),
            ("unlisted-cn-cdn.unlisted-test-99173.com", "CN", "DIRECT"),
            ("unlisted-us-site.unlisted-test-99173.com", "US", "PROXY"),
        ],
        "Lite 4-table base anchors",
    )

    # 4. Grouped base edition (lazy-dns-group.conf)
    grp_base = ConfigRouter("lazy-dns-group.conf")
    grp_base.assert_cases(
        [
            ("192.168.1.1", None, "DIRECT"),
            ("www.apple.com.cn", None, "苹果服务"),
            ("tik-tokapi.com", None, "TikTok"),
            ("challenges.cloudflare.com", None, "PROXY"),
            ("amazon.cn", None, "DIRECT"),
            ("doubleclick.net", None, "谷歌服务"),
            ("ad.12306.cn", None, "DIRECT"),
        ],
        "grouped-base anchors",
    )

    # 5. FULL 100% pure-ad regression across BOTH ad-blocking configs (640/640 each!)
    ad_cases = [(d, None, "REJECT") for d in all_ad_domains]
    lite_ad.assert_cases(ad_cases, f"FULL pure-ad regression ({len(ad_cases)})")
    grp_ad.assert_cases(ad_cases, f"FULL pure-ad regression ({len(ad_cases)})")

    check_upstream_health()
    check_shrinkage()
    print("[ALL PASS] v4.2 Lite (5-table), 8 shared CDN cleanups, 4-config consistency, 100% pure-ad regression & 168h UTC fallback guards passed.")


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print(f"[FAIL] {e}", file=sys.stderr)
        sys.exit(1)
