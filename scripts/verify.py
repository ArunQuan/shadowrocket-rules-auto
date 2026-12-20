#!/usr/bin/env python3
"""Strict post-build audit for v4 Shadowrocket configs: OOM guard, ultra-low-latency DNS, strict pure-ad & 58 routing anchors."""

from __future__ import annotations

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

HARD_MINIMUMS = {
    "mirrored_rulesets": 30,
    "adblock_rules": 500,
    "China": 50_000,
    "Global": 10_000,
    "Apple": 500,
    "AI": 50,
}

MAX_CONF_BYTES = 128 * 1024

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
)

SHRINK_THRESHOLD_PCT = 25.0

RULESET_RE = re.compile(r"^RULE-SET,(https://[^,\s]+),([^,\s]+)")
IP_RULE_RE = re.compile(r"^(IP-CIDR|IP-CIDR6|IP6-CIDR|IP-ASN|GEOIP),", re.I)
FORBIDDEN_NOISE_RE = re.compile(r"^(USER-AGENT|URL-REGEX|PROCESS-NAME),", re.I)
IPV4_KW_RE = re.compile(r"^DOMAIN-KEYWORD,\d{1,3}\.\d{1,3}\.\d{1,3}\.$", re.I)


def has_no_resolve(rule_line: str) -> bool:
    code = rule_line.split("#", 1)[0].strip()
    parts = [p.strip().lower() for p in code.split(",")]
    return "no-resolve" in parts[2:]


def check_ruleset_file(path: Path) -> None:
    if not path.is_file():
        raise AssertionError(f"Missing mirrored ruleset file: {path}")
    lines = path.read_text(encoding="utf-8").splitlines()
    for idx, raw in enumerate(lines, 1):
        s = raw.strip()
        if not s or s.startswith("#") or s.startswith(";"):
            continue
        if FORBIDDEN_NOISE_RE.match(s):
            raise AssertionError(f"MITM-only/noise rule not stripped in {path.name}:{idx}: {s}")
        if IPV4_KW_RE.match(s):
            raise AssertionError(f"Bogus IP-prefix DOMAIN-KEYWORD not converted in {path.name}:{idx}: {s}")
        if s.upper().startswith("IP-CIDR,") and ":" in s.split(",")[1]:
            raise AssertionError(f"IPv6 CIDR tagged as IP-CIDR in {path.name}:{idx}: {s}")
        if IP_RULE_RE.match(s) and not has_no_resolve(s):
            raise AssertionError(f"IP rule missing no-resolve in {path.name}:{idx}: {s}")


def check_adblock_ruleset() -> int:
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

    domains: set[str] = set()
    for idx, s in enumerate(lines, 1):
        parts = [p.strip() for p in s.split(",")]
        if len(parts) < 2:
            raise AssertionError(f"Malformed rule in AdBlockStrict.list:{idx}: {s}")
        dom = parts[1].lower().strip(".")
        domains.add(dom)
        if dom in FORBIDDEN_PROTECTED_REJECTS:
            raise AssertionError(f"AdBlockStrict.list:{idx} leaked protected business/CDN domain: {s}")

    for req_ad in REQUIRED_STRICT_REJECTS:
        if req_ad not in domains:
            raise AssertionError(f"AdBlockStrict.list missing required pure-ad domain: {req_ad}")

    print(f"[PASS] rules/AdBlockStrict.list: {len(lines)} surgical domestic+foreign pure-ad rules ({ad_path.stat().st_size / 1024:.1f}KB)")
    return len(lines)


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
        for grp_marker in ("苹果海外 =", "苹果服务 =", "tolerance=50", "San Jose", "家宽", "HKG", "NRT"):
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
                ruleset_order.append((Path(rel).name, policy))
                continue
            if IP_RULE_RE.match(s):
                if s.upper() == "GEOIP,CN,DIRECT":
                    bare_geoip_count += 1
                elif not has_no_resolve(s):
                    raise AssertionError(f"{fname}:{idx} unguarded IP rule: {s}")

    names = [n for n, _ in ruleset_order]
    policies = dict(ruleset_order)

    if len(ruleset_order) < 20:
        raise AssertionError(f"{fname} has too few RULE-SET entries: {len(ruleset_order)}")
    if bare_geoip_count != 1:
        raise AssertionError(f"{fname} expected exactly 1 bare GEOIP,CN,DIRECT, got {bare_geoip_count}")
    if expect_groups and pg_count < 6:
        raise AssertionError(f"{fname} expected proxy groups, got {pg_count}")
    if not expect_groups and pg_count > 0:
        raise AssertionError(f"{fname} should not contain proxy groups, got {pg_count}")

    assert names[0] == "Lan.list", f"{fname}: Lan.list must be first RULE-SET, got {names[0]}"
    assert policies.get("SteamCN.list") == "DIRECT", f"{fname}: SteamCN.list must be DIRECT"
    assert policies.get("MicrosoftCN.list") == "DIRECT", f"{fname}: MicrosoftCN.list must be DIRECT"
    assert names.index("SteamCN.list") < names.index("Steam.list"), f"{fname}: SteamCN must precede Steam"
    assert names.index("MicrosoftCN.list") < names.index("Microsoft.list"), f"{fname}: MicrosoftCN must precede Microsoft"
    assert names.index("AppleOverseas.list") < names.index("Apple.list"), f"{fname}: AppleOverseas must precede Apple"
    assert names.index("DouYin.list") < names.index("TikTok.list"), f"{fname}: DouYin must precede TikTok"
    assert names.index("China.list") < names.index("Global.list"), f"{fname}: China must precede Global"

    if expect_ads:
        assert "AdBlockStrict.list" in policies, f"{fname}: missing AdBlockStrict.list RULE-SET"
        assert policies["AdBlockStrict.list"] == "REJECT", f"{fname}: AdBlockStrict.list must use REJECT"
        assert names.index("Lan.list") < names.index("AdBlockStrict.list"), f"{fname}: Lan must precede AdBlockStrict"
        assert names.index("AdBlockStrict.list") < names.index("China.list"), (
            f"{fname}: AdBlockStrict.list must precede China.list so verified domestic pure ads are blocked"
        )
        assert names.index("AdBlockStrict.list") < names.index("Google.list"), (
            f"{fname}: AdBlockStrict.list must precede Google.list so foreign Google ads are blocked"
        )
    else:
        assert "AdBlockStrict.list" not in policies, f"{fname}: base edition should not include AdBlockStrict.list"

    print(
        f"[PASS] {fname}: {size_bytes / 1024:.1f}KB, rulesets={len(ruleset_order)}, "
        f"groups={pg_count}, adblock_ruleset={expect_ads}"
    )


def simulate_routing_anchors(fname: str, cases: list[tuple[str, str | None, str]]) -> None:
    """Evaluate real top-down Shadowrocket matching order across the config and all mirrored RULE-SETs."""
    text = (ROOT / fname).read_text(encoding="utf-8")
    in_rule = False
    compiled: list[tuple[str, str, str, str]] = []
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
                compiled.append((lp[0].upper(), lp[1].lower(), policy, rel))
        elif rtype == "FINAL":
            compiled.append(("FINAL", "*", parts[1], fname))
        elif rtype == "GEOIP":
            compiled.append(("GEOIP", parts[1].upper(), parts[2], fname))
        elif len(parts) >= 3:
            compiled.append((rtype, parts[1].lower(), parts[2], fname))

    def eval_one(target: str, fake_geoip: str | None) -> tuple[str, str]:
        ip_obj = None
        try:
            ip_obj = ipaddress.ip_address(target)
        except ValueError:
            dom = target.lower().strip(".")
        for rtype, val, policy, src in compiled:
            if ip_obj is None:
                if rtype == "DOMAIN" and dom == val:
                    return policy, src
                if rtype == "DOMAIN-SUFFIX" and (dom == val or dom.endswith("." + val)):
                    return policy, src
                if rtype == "DOMAIN-KEYWORD" and val in dom:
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

    failures: list[str] = []
    for target, geo, expected in cases:
        actual, src = eval_one(target, geo)
        if actual != expected:
            failures.append(f"  {target} (geo={geo}): expected={expected}, actual={actual} via {src}")
    if failures:
        raise AssertionError(f"Routing anchor simulation failed for {fname}:\n" + "\n".join(failures))
    print(f"[PASS] {fname}: end-to-end rule simulation passed {len(cases)}/{len(cases)} anchors")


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


def main() -> None:
    check_adblock_ruleset()
    for fname, exp_grp, exp_ad in CONFIGS:
        check_config(fname, exp_grp, exp_ad)
    simulate_routing_anchors(
        "lazy-dns-group-ad.conf",
        [
            # LAN
            ("192.168.1.1", None, "DIRECT"),
            ("100.64.0.1", None, "DIRECT"),
            ("router.asus.com", None, "DIRECT"),
            # Domestic high-bandwidth CDN offload
            ("dl.steam.clngaa.com", None, "DIRECT"),
            ("steamcontent.com", None, "DIRECT"),
            ("windowsupdate.com", None, "DIRECT"),
            ("msftconnecttest.com", None, "DIRECT"),
            ("officecdn.microsoft.com", None, "DIRECT"),
            # Verified pure domestic ads MUST be blocked
            ("ad.12306.cn", None, "REJECT"),
            ("ad.qq.com", None, "REJECT"),
            ("c2.gdt.qq.com", None, "REJECT"),
            ("ads-img-al.xhscdn.com", None, "REJECT"),
            ("pos.baidu.com", None, "REJECT"),
            # Verified pure foreign ads MUST be blocked
            ("doubleclick.net", None, "REJECT"),
            ("pagead2.googlesyndication.com", None, "REJECT"),
            ("googleadservices.com", None, "REJECT"),
            ("cdn.taboola.com", None, "REJECT"),
            ("widgets.outbrain.com", None, "REJECT"),
            # E-commerce ordering, payment, image CDNs MUST go DIRECT (0% disruption)
            ("img2.360buyimg.com", None, "DIRECT"),
            ("mapi.m.jd.com", None, "DIRECT"),
            ("kepler.jd.com", None, "DIRECT"),
            ("hybrid.miniapp.taobao.com", None, "DIRECT"),
            ("wcp.taobao.com", None, "DIRECT"),
            ("p3-sign.douyinpic.com", None, "DIRECT"),
            ("p3-tt.byteimg.com", None, "DIRECT"),
            ("sns-img-bd.xhscdn.com", None, "DIRECT"),
            ("tx2.a.kwimgs.com", None, "DIRECT"),
            ("www.baidu.com", None, "DIRECT"),
            ("www.taobao.com", None, "DIRECT"),
            ("www.jd.com", None, "DIRECT"),
            ("www.futunn.com", None, "DIRECT"),
            ("api.snssdk.com", None, "DIRECT"),
            # Apple dual-account
            ("tv.apple.com", None, "苹果海外"),
            ("guzzoni.apple.com", None, "苹果海外"),
            ("apple-relay.apple.com", None, "苹果海外"),
            ("podcasts.apple.com", None, "苹果海外"),
            ("swscan.apple.com", None, "苹果服务"),
            ("mzstatic.com", None, "苹果服务"),
            # Overseas services & checkout/analytics MUST NOT be blocked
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
            ("www.youtube.com", None, "YouTube"),
            ("github.com", None, "PROXY"),
            ("steamcommunity.com", None, "游戏平台"),
            ("www.bilibili.com", None, "哔哩哔哩"),
            ("www.google.com", None, "谷歌服务"),
            ("www.google.cn", None, "谷歌服务"),
            ("www.tiktok.com", None, "TikTok"),
            ("onedrive.live.com", None, "微软服务"),
            # Unknown IP fallback
            ("unlisted-cn-cdn.unlisted-test-99173.com", "CN", "DIRECT"),
            ("unlisted-us-site.unlisted-test-99173.com", "US", "PROXY"),
        ],
    )
    simulate_routing_anchors(
        "lazy-dns.conf",
        [
            ("192.168.1.1", None, "DIRECT"),
            ("dl.steam.clngaa.com", None, "DIRECT"),
            ("windowsupdate.com", None, "DIRECT"),
            ("tv.apple.com", None, "PROXY"),
            ("swscan.apple.com", None, "DIRECT"),
            ("doubleclick.net", None, "PROXY"),
            ("ad.12306.cn", None, "DIRECT"),
            ("www.google.cn", None, "PROXY"),
            ("p3-sign.douyinpic.com", None, "DIRECT"),
            ("unlisted-cn-cdn.unlisted-test-99173.com", "CN", "DIRECT"),
            ("unlisted-us-site.unlisted-test-99173.com", "US", "PROXY"),
        ],
    )
    check_shrinkage()
    print("[ALL PASS] v4 ultra-low-latency, strict domestic+foreign pure-ad, 69 routing anchors & shrinkage guards passed.")


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print(f"[FAIL] {e}", file=sys.stderr)
        sys.exit(1)
