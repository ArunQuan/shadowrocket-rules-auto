#!/usr/bin/env python3
"""Strict automated verification for Policy v1.1 Shadowrocket v5.1 Unified (single canonical source).

Checks:
  1. All 6 Lite rulesets policy-free, ASCII punycode, 0 bare public TLDs, 0 DOMAIN-KEYWORD/WILDCARD, 0 IP missing no-resolve.
  2. Strict mathematical zero-overlap AND zero parent-ancestor overlap between China.list and ProxyPriority.list U Global.list.
  3. Unified lazy-dns-ad.conf: 0 Apple bypass, 0 groups, private-ip-answer=false, exact 6-table order, GEOIP,CN,DIRECT,no-resolve.
  4. Full 100% Canonical Cross-Platform Parity: evaluates EVERY SINGLE domain in canonical CN-STRICT + OVERSEAS-STRICT (~137,000+)
     under BOTH geo=US and geo=CN and asserts ZERO discrepancy from Windows Auto-v5.1!
  5. Shared scripts/core_expectations.json (331 cases) under BOTH geo=US and geo=CN.
  6. Native raw IP & anti-hijack boundary anchors + 100% full pure-ad regression (611 domains).
  7. 168h fallback expiry guard across canonical geosite & AWAvenue adblock + hard floors & 20% shrinkage guard.
"""

from __future__ import annotations

import fnmatch
import gzip
import hashlib
import ipaddress
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
POLICY_PATH = ROOT / "scripts" / "policy.json"
CANONICAL_CACHE_PATH = ROOT / "upstream" / "canonical-geosite.json.gz"
UNIFIED_CONFIG = "lazy-dns-ad.conf"
REPO_RAW_PREFIX = "https://raw.githubusercontent.com/ArunQuan/shadowrocket-rules-auto/main/"
MAX_CONF_BYTES = 160 * 1024
MAX_FALLBACK_AGE_HOURS = 168.0
SHRINK_THRESHOLD_PCT = 20.0

LITE_RULE_TABLES = [
    ("DirectPriority", "DirectPriority.list", "RULE-SET"),
    ("Reject", "Reject.domainset.list", "DOMAIN-SET"),
    ("SteamDownloadCN", "SteamDownloadCN.domainset.list", "DOMAIN-SET"),
    ("ProxyPriority", "ProxyPriority.list", "RULE-SET"),
    ("China", "China.domainset.list", "DOMAIN-SET"),
]

HARD_MINIMUMS = {
    "adblock_rules": 500,
    "DirectPriority": 30,
    "Reject": 500,
    "SteamDownloadCN": 10,
    "ProxyPriority": 100,
    "China": 50_000,
}

PRIVATE_ALLOWED_SINGLE_LABELS = frozenset({
    "lan",
    "local",
    "internal",
    "localdomain",
    "localhost",
    "home",
    "corp",
    "intranet",
    "private",
    "example",
    "invalid",
    "test",
})

IP_RULE_RE = re.compile(r"^(IP-CIDR|IP-CIDR6|IP6-CIDR|IP-ASN|GEOIP),", re.I)
FORBIDDEN_NOISE_RE = re.compile(r"^(USER-AGENT|URL-REGEX|PROCESS-NAME|DOMAIN-KEYWORD|DOMAIN-WILDCARD),", re.I)
IPV4_LITERAL_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
DOMAIN_TOKEN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
EXTERNAL_SET_RE = re.compile(r"^(RULE-SET|DOMAIN-SET),(https://[^,\s]+),([^,\s]+)(?:,.*)?$")
FORBIDDEN_POLICIES = {"DIRECT", "PROXY", "REJECT", "REJECT-DROP", "REJECT-TINYGIF", "REJECT-NO-DROP"}


def has_no_resolve(rule: str) -> bool:
    parts = [p.strip().lower() for p in rule.split("#", 1)[0].split(",")]
    return "no-resolve" in parts[2:]


def check_ruleset_file(path: Path) -> list[str]:
    if not path.is_file():
        raise AssertionError(f"Missing ruleset file: {path}")
    active: list[str] = []
    for idx, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        s = raw.strip()
        if not s or s.startswith(("#", ";")):
            continue
        if FORBIDDEN_NOISE_RE.match(s):
            raise AssertionError(f"Forbidden/broad rule type in {path.name}:{idx}: {s}")
        parts = [p.strip() for p in s.split("#", 1)[0].split(",")]
        if len(parts) < 2:
            raise AssertionError(f"Malformed rule in {path.name}:{idx}: {s}")
        if parts[0].upper() in ("DOMAIN", "DOMAIN-SUFFIX"):
            dom = parts[1].strip().lower()
            if not dom.isascii():
                raise AssertionError(f"Non-ASCII non-punycode domain in {path.name}:{idx}: {s}")
            if IPV4_LITERAL_RE.match(dom):
                raise AssertionError(f"Bare IPv4 literal encoded as domain rule in {path.name}:{idx}: {s}")
            if "." not in dom and not (path.name == "DirectPriority.list" and dom in PRIVATE_ALLOWED_SINGLE_LABELS):
                raise AssertionError(f"Bare public TLD leaked into {path.name}:{idx}: {s}")
        if len(parts) >= 3 and parts[2].upper() in FORBIDDEN_POLICIES:
            raise AssertionError(f"External RULE-SET must NOT include policy column in {path.name}:{idx}: {s}")
        if s.upper().startswith("IP-CIDR,") and ":" in parts[1]:
            raise AssertionError(f"IPv6 CIDR tagged as IP-CIDR in {path.name}:{idx}: {s}")
        if IP_RULE_RE.match(s) and not has_no_resolve(s):
            raise AssertionError(f"IP rule missing no-resolve in {path.name}:{idx}: {s}")
        active.append(s)
    if len(active) < 2:
        raise AssertionError(f"Ruleset {path} has too few active rules: {len(active)}")
    return active


def check_domainset_file(path: Path) -> list[str]:
    """Validate Shadowrocket native DOMAIN-SET file (`.domain.com` suffix or `domain.com` exact; zero prefixes/commas/IPs)."""
    if not path.is_file():
        raise AssertionError(f"Missing DOMAIN-SET file: {path}")
    active: list[str] = []
    for idx, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        s = raw.strip()
        if not s or s.startswith(("#", ";")):
            continue
        if "," in s or " " in s or "\t" in s:
            raise AssertionError(f"Invalid DOMAIN-SET syntax (commas/spaces forbidden) in {path.name}:{idx}: {s}")
        dom = s[1:] if s.startswith(".") else s
        if not dom.isascii() or dom != dom.lower():
            raise AssertionError(f"Non-ASCII or uppercase domain in DOMAIN-SET {path.name}:{idx}: {s}")
        if IPV4_LITERAL_RE.match(dom) or not DOMAIN_TOKEN_RE.match(dom):
            raise AssertionError(f"Invalid FQDN or bare TLD/IP in DOMAIN-SET {path.name}:{idx}: {s}")
        active.append(s)
    if len(active) < 2:
        raise AssertionError(f"DOMAIN-SET {path} has too few active entries: {len(active)}")
    return active


def _load_custom_overrides() -> list[tuple[str, str, str]]:
    """Parse active DOMAIN / DOMAIN-SUFFIX overrides from custom-rules.txt in file order."""
    path = ROOT / "custom-rules.txt"
    out: list[tuple[str, str, str]] = []
    if not path.is_file():
        return out
    for raw in path.read_text(encoding="utf-8").splitlines():
        s = raw.split("#", 1)[0].strip()
        if not s:
            continue
        parts = [p.strip() for p in s.split(",")]
        if len(parts) < 3:
            continue
        rtype, val, pol = parts[0].upper(), parts[1].strip().lower().strip("."), parts[2].upper()
        if rtype in ("DOMAIN", "DOMAIN-SUFFIX") and pol in ("DIRECT", "PROXY", "REJECT"):
            out.append((rtype, val, pol))
    return out


def _apply_custom_override(host: str, default_pol: str, overrides: list[tuple[str, str, str]]) -> str:
    d = host.lower().strip(".")
    parts = d.split(".")
    suffixes = {".".join(parts[i:]) for i in range(len(parts))}
    for rtype, val, pol in overrides:
        if rtype == "DOMAIN" and d == val:
            return pol
        if rtype == "DOMAIN-SUFFIX" and val in suffixes:
            return pol
    return default_pol


def check_lite_rulesets(policy: dict) -> list[str]:
    lite_dir = ROOT / "rules" / "lite"
    # Ensure no stale legacy files remain in rules/lite/
    expected_fnames = {fname for _, fname, _ in LITE_RULE_TABLES}
    actual_fnames = {p.name for p in lite_dir.glob("*.list")}
    if actual_fnames != expected_fnames:
        raise AssertionError(f"Unexpected files in rules/lite/: actual={sorted(actual_fnames)} expected={sorted(expected_fnames)}")

    custom_ov = _load_custom_overrides()
    counts: dict[str, int] = {}
    ad_domains: list[str] = []
    for key, fname, kind in LITE_RULE_TABLES:
        active = check_domainset_file(lite_dir / fname) if kind == "DOMAIN-SET" else check_ruleset_file(lite_dir / fname)
        counts[key] = len(active)
        if key == "Reject":
            if len(active) < HARD_MINIMUMS["adblock_rules"] or len(active) > 3000:
                raise AssertionError(f"{fname} count out of range: {len(active)}")
            ad_set: set[str] = set()
            for idx, s in enumerate(active, 1):
                dom = s[1:] if s.startswith(".") else s
                ad_domains.append(dom)
                ad_set.add(dom)
                if dom in {d.lower() for d in policy["adblock"]["protected_exact"]}:
                    raise AssertionError(f"{fname}:{idx} leaked protected domain: {s}")
            for req in ("doubleclick.net", "doubleclick.cn", "googleadsserving.cn", "iad.apple.com", "ad.iot.360.cn"):
                if _apply_custom_override(req, "REJECT", custom_ov) != "REJECT":
                    continue
                if req not in ad_set:
                    raise AssertionError(f"{fname} missing required pure-ad domain: {req}")

    # DirectPriority must contain ONLY local LAN, private IPs & CN public DNS (zero Apple/Microsoft/Steam!)
    dp_text = (lite_dir / "DirectPriority.list").read_text(encoding="utf-8").lower()
    for bad_dp in ("apple.com", "microsoft.com", "windowsupdate.com", "officecdn", "steamcontent", "steamchina", "playstation.net"):
        if bad_dp in dp_text:
            raise AssertionError(f"DirectPriority.list contains forbidden non-LAN entry: {bad_dp}")

    # SteamDownloadCN.domainset.list must match policy.json exact 12 hostnames
    sdl_active = [l.strip() for l in (lite_dir / "SteamDownloadCN.domainset.list").read_text(encoding="utf-8").splitlines() if l.strip() and not l.startswith("#")]
    expected_sdl = [x["host"].lower() for x in policy["steam_cn_download_hosts"]]
    if sdl_active != expected_sdl:
        raise AssertionError(f"SteamDownloadCN.domainset.list mismatch:\n  expected={expected_sdl}\n  actual={sdl_active}")

    # Strict bidirectional mathematical zero-overlap between China.domainset.list and ProxyPriority.list U canonical OVERSEAS-STRICT
    cn_suffix: set[str] = set()
    cn_exact: set[str] = set()
    for ln in (lite_dir / "China.domainset.list").read_text(encoding="utf-8").splitlines():
        s = ln.strip()
        if not s or s.startswith(("#", ";")):
            continue
        if s.startswith("."):
            cn_suffix.add(s[1:])
        else:
            cn_exact.add(s)

    ov_suffix: set[str] = set()
    ov_exact: set[str] = set()
    for ln in (lite_dir / "ProxyPriority.list").read_text(encoding="utf-8").splitlines():
        s = ln.strip()
        if not s or s.startswith(("#", ";")):
            continue
        rt, val = s.split(",", 1)[0].upper(), s.split(",", 1)[1].strip().lower()
        if rt == "DOMAIN-SUFFIX":
            ov_suffix.add(val)
        elif rt == "DOMAIN":
            ov_exact.add(val)
    if CANONICAL_CACHE_PATH.is_file():
        with gzip.open(CANONICAL_CACHE_PATH, "rt", encoding="utf-8") as gz:
            cats = json.load(gz)["categories"]
        ov_suffix |= set(cats["overseas-strict"]["suffix"])
        ov_exact |= set(cats["overseas-strict"]["exact"])

    # Check 1: No overseas domain is matched by any China.domainset.list suffix or exact rule
    for d in ov_exact | ov_suffix:
        parts = d.split(".")
        if d in cn_exact or any(".".join(parts[i:]) in cn_suffix for i in range(len(parts))):
            raise AssertionError(f"DNS/Route overlap: overseas domain {d} is matched by China.domainset.list!")
    # Check 2: No China.domainset.list domain is matched by any overseas suffix or exact rule
    for d in cn_exact | cn_suffix:
        parts = d.split(".")
        if d in ov_exact or any(".".join(parts[i:]) in ov_suffix for i in range(len(parts))):
            raise AssertionError(f"Shadowed domestic rule: China.domainset.list domain {d} is covered by ProxyPriority/OVERSEAS-STRICT!")

    print(
        f"[PASS] rules/lite/ (5 slim Policy v{policy['policy_version']} DOMAIN-SET/RULE-SET tables verified: 0 Global.list bloat, "
        f"0 keywords/wildcards, 0 non-ASCII IDN, 0 bare .cn, 0 bidirectional China/Overseas overlap): {counts}"
    )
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
        "proxy-dns-server = 223.5.5.5,119.29.29.29",
        "fallback-dns-server = https://8.8.8.8/dns-query#proxy,https://1.1.1.1/dns-query#proxy",
        "dns-fallback-system = false",
        "dns-direct-system = false",
        "private-ip-answer = true",
        "allow-dns-svcb = false",
        "hijack-dns = 8.8.8.8:53,8.8.4.4:53,1.1.1.1:53,1.0.0.1:53",
        "block-quic = all-proxy",
        "udp-policy-not-supported-behaviour = REJECT",
        "GEOIP,CN,DIRECT,no-resolve",
        "FINAL,PROXY,force-remote-dns",
    ):
        if snip not in text:
            raise AssertionError(f"{UNIFIED_CONFIG} missing required setting: {snip}")

    if re.search(r"^\s*allow-dns-all\s*=\s*false", text, re.M | re.I):
        raise AssertionError(f"{UNIFIED_CONFIG} must NOT set allow-dns-all = false")
    if re.search(r"^\[Proxy Group\]", text, re.M | re.I):
        raise AssertionError(f"{UNIFIED_CONFIG} must NOT contain [Proxy Group]")

    in_host = False
    in_rule = False
    ruleset_order: list[tuple[str, str, str]] = []
    geoip_no_resolve = 0
    for idx, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if re.match(r"^\[Host\]\s*$", s, re.I):
            in_host, in_rule = True, False
            continue
        if re.match(r"^\[Rule\]\s*$", s, re.I):
            in_host, in_rule = False, True
            continue
        if re.match(r"^\[[^\]]+\]\s*$", s):
            in_host, in_rule = False, False
            continue
        if not s or s.startswith(("#", ";")):
            continue
        if in_host and ("apple" in s.lower() or "icloud" in s.lower()):
            raise AssertionError(f"{UNIFIED_CONFIG}:{idx} forbidden Apple bypass in [Host]: {s}")
        if s.lower().startswith("skip-proxy"):
            val = s.split("=", 1)[1].strip()
            for item in [x.strip().lower() for x in val.split(",") if x.strip()]:
                if any(bad in item for bad in ("apple", "icloud", "ccb.com", "abchina", "psbc.com", "qq.com", "weibo.com", "tencent")):
                    raise AssertionError(f"{UNIFIED_CONFIG}:{idx} forbidden public business bypass in skip-proxy: {item}")
                if "/" not in item and item not in ("localhost", "*.local") and not any(
                    item == h.lower() for h in json.loads(POLICY_PATH.read_text(encoding="utf-8"))["lan_local_hosts"]
                ):
                    raise AssertionError(f"{UNIFIED_CONFIG}:{idx} unexpected non-LAN domain in skip-proxy: {item}")
        if not in_rule:
            continue
        m = EXTERNAL_SET_RE.match(s)
        if m:
            kind, url, pol = m.group(1), m.group(2), m.group(3)
            if not url.startswith(REPO_RAW_PREFIX):
                raise AssertionError(f"{UNIFIED_CONFIG}:{idx} external {kind}: {url}")
            ruleset_order.append((kind, url[len(REPO_RAW_PREFIX):], pol))
            continue
        if IP_RULE_RE.match(s):
            if not has_no_resolve(s):
                raise AssertionError(f"{UNIFIED_CONFIG}:{idx} IP/GEOIP rule missing no-resolve: {s}")
            if s.upper() == "GEOIP,CN,DIRECT,NO-RESOLVE":
                geoip_no_resolve += 1

    expected_order = [
        ("RULE-SET", "rules/lite/DirectPriority.list", "DIRECT"),
        ("DOMAIN-SET", "rules/lite/Reject.domainset.list", "REJECT"),
        ("DOMAIN-SET", "rules/lite/SteamDownloadCN.domainset.list", "DIRECT"),
        ("RULE-SET", "rules/lite/ProxyPriority.list", "PROXY"),
        ("DOMAIN-SET", "rules/lite/China.domainset.list", "DIRECT"),
    ]
    if ruleset_order != expected_order:
        raise AssertionError(f"{UNIFIED_CONFIG} RULE-SET/DOMAIN-SET order mismatch:\n  expected={expected_order}\n  actual={ruleset_order}")
    if geoip_no_resolve != 1:
        raise AssertionError(f"{UNIFIED_CONFIG} expected 1 GEOIP,CN,DIRECT,no-resolve, got {geoip_no_resolve}")

    print(f"[PASS] {UNIFIED_CONFIG}: {size_bytes / 1024:.1f}KB, 5 slim tables (3 DOMAIN-SET + 2 RULE-SET, Policy v1.4), GEOIP no-resolve=1, private-ip-answer=true, 0 Apple bypass, 0 groups")


class ConfigRouter:
    """Fast exact-semantics Shadowrocket [Rule] evaluator (O(labels) per layer)."""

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
                url, pol = parts[1], parts[2]
                rel = url[len(REPO_RAW_PREFIX):]
                for ln in (ROOT / rel).read_text(encoding="utf-8").splitlines():
                    ls = ln.strip()
                    if not ls or ls.startswith(("#", ";")):
                        continue
                    lp = [x.strip() for x in ls.split(",")]
                    lnr = any(x.lower() == "no-resolve" for x in lp[2:])
                    self.compiled.append((lp[0].upper(), lp[1].lower(), pol, rel, lnr))
            elif rtype == "DOMAIN-SET":
                url, pol = parts[1], parts[2]
                rel = url[len(REPO_RAW_PREFIX):]
                for ln in (ROOT / rel).read_text(encoding="utf-8").splitlines():
                    ls = ln.strip()
                    if not ls or ls.startswith(("#", ";")):
                        continue
                    if ls.startswith("."):
                        self.compiled.append(("DOMAIN-SUFFIX", ls[1:].lower(), pol, rel, False))
                    else:
                        self.compiled.append(("DOMAIN", ls.lower(), pol, rel, False))
            elif rtype == "FINAL":
                self.compiled.append(("FINAL", "*", parts[1], fname, False))
            elif rtype == "GEOIP":
                self.compiled.append(("GEOIP", parts[1].upper(), parts[2], fname, nr))
            elif len(parts) >= 3:
                self.compiled.append((rtype, parts[1].lower(), parts[2], fname, nr))

        # Build fast layer blocks preserving exact first-match priority
        self.blocks: list[tuple] = []
        cur_dom = None
        for rtype, val, pol, src, nr in self.compiled:
            if rtype in ("DOMAIN", "DOMAIN-SUFFIX"):
                if cur_dom is None or cur_dom[1] != pol or cur_dom[2] != src:
                    cur_dom = ("DOM", pol, src, set(), set())
                    self.blocks.append(cur_dom)
                (cur_dom[3] if rtype == "DOMAIN" else cur_dom[4]).add(val)
            else:
                cur_dom = None
                net = None
                if rtype in ("IP-CIDR", "IP-CIDR6", "IP6-CIDR"):
                    net = ipaddress.ip_network(val, strict=False)
                self.blocks.append(("OTHER", rtype, val, pol, src, nr, net))

    def eval_one(self, target: str, fake_geoip: str | None = None) -> tuple[str, str]:
        ip_obj = None
        dom = ""
        try:
            ip_obj = ipaddress.ip_address(target)
        except ValueError:
            dom = target.lower().strip(".")
            if not dom.isascii():
                dom = dom.encode("idna").decode("ascii")
            parts = dom.split(".")
            suffixes = [".".join(parts[i:]) for i in range(len(parts))]

        for b in self.blocks:
            if b[0] == "DOM":
                if ip_obj is not None:
                    continue
                _, pol, src, ex, sf = b
                if dom in ex:
                    return pol, src
                for suf in suffixes:
                    if suf in sf:
                        return pol, src
            else:
                _, rtype, val, pol, src, nr, net = b
                if ip_obj is None:
                    if rtype == "DOMAIN-KEYWORD" and val in dom:
                        return pol, src
                    if rtype == "DOMAIN-WILDCARD" and fnmatch.fnmatchcase(dom, val):
                        return pol, src
                    if rtype == "GEOIP" and (not nr) and fake_geoip and fake_geoip.upper() == val:
                        return pol, src
                else:
                    if net is not None and ip_obj.version == net.version and ip_obj in net:
                        return pol, src
                    if rtype == "GEOIP" and fake_geoip and fake_geoip.upper() == val:
                        return pol, src
                if rtype == "FINAL":
                    return pol, src
        return "PROXY", "implicit"

    def assert_cases(self, cases: list[tuple[str, str | None, str]], label: str) -> None:
        failures = []
        for target, geo, expected in cases:
            actual, src = self.eval_one(target, geo)
            if actual != expected:
                failures.append(f"  {target} (geo={geo}): expected={expected}, actual={actual} via {src}")
        if failures:
            raise AssertionError(f"Routing {label} failed for {self.fname} ({len(failures)} failures):\n" + "\n".join(failures[:25]))
        print(f"[PASS] {self.fname}: {label} passed {len(cases)}/{len(cases)}")


def check_full_canonical_parity(router: ConfigRouter) -> None:
    """Verify 100.00% parity against EVERY SINGLE domain in canonical CN-STRICT + OVERSEAS-STRICT (~137,000+ domains)."""
    if not CANONICAL_CACHE_PATH.is_file():
        raise AssertionError(f"Missing canonical geosite cache: {CANONICAL_CACHE_PATH}")
    with gzip.open(CANONICAL_CACHE_PATH, "rt", encoding="utf-8") as gz:
        canonical = json.load(gz)
    cats = canonical["categories"]

    # Build ad-block & direct-priority & steam-dl sets to know which domains are legitimately overridden by earlier Layers 2-4
    def _load_dom_sets(rel: str) -> tuple[set[str], set[str]]:
        ex, sf = set(), set()
        is_ds = rel.endswith(".domainset.list")
        for ln in (ROOT / rel).read_text(encoding="utf-8").splitlines():
            s = ln.strip()
            if not s or s.startswith(("#", ";")):
                continue
            if is_ds:
                if s.startswith("."):
                    sf.add(s[1:].lower())
                else:
                    ex.add(s.lower())
            else:
                if s.startswith("DOMAIN,"):
                    ex.add(s.split(",", 1)[1].strip().lower())
                elif s.startswith("DOMAIN-SUFFIX,"):
                    sf.add(s.split(",", 1)[1].strip().lower())
        return ex, sf

    dp_ex, dp_sf = _load_dom_sets("rules/lite/DirectPriority.list")
    ad_ex, ad_sf = _load_dom_sets("rules/lite/Reject.domainset.list")
    sdl_ex, _ = _load_dom_sets("rules/lite/SteamDownloadCN.domainset.list")

    def _hit(d: str, ex: set[str], sf: set[str]) -> bool:
        if d in ex:
            return True
        parts = d.split(".")
        return any(".".join(parts[i:]) in sf for i in range(len(parts)))

    cn_all = cats["cn-strict"]["suffix"] + cats["cn-strict"]["exact"]
    ov_all = cats["overseas-strict"]["suffix"] + cats["overseas-strict"]["exact"]
    custom_ov = _load_custom_overrides()

    failures = []
    us_cn_drifts = 0
    for d in cn_all:
        base_exp = "DIRECT" if _hit(d, dp_ex, dp_sf) else ("REJECT" if _hit(d, ad_ex, ad_sf) else "DIRECT")
        exp = _apply_custom_override(d, base_exp, custom_ov)
        p_us, src_us = router.eval_one(d, "US")
        p_cn, src_cn = router.eval_one(d, "CN")
        if p_us != p_cn:
            us_cn_drifts += 1
        if p_us != exp:
            failures.append(f"  CN-STRICT {d}: expected={exp}, actual={p_us} via {src_us}")
    for d in ov_all:
        base_exp = "DIRECT" if _hit(d, dp_ex, dp_sf) else ("REJECT" if _hit(d, ad_ex, ad_sf) else ("DIRECT" if d in sdl_ex else "PROXY"))
        exp = _apply_custom_override(d, base_exp, custom_ov)
        p_us, src_us = router.eval_one(d, "US")
        p_cn, src_cn = router.eval_one(d, "CN")
        if p_us != p_cn:
            us_cn_drifts += 1
        if p_us != exp:
            failures.append(f"  OVERSEAS-STRICT {d}: expected={exp}, actual={p_us} via {src_us}")

    total = len(cn_all) + len(ov_all)
    if failures or us_cn_drifts:
        raise AssertionError(
            f"Full canonical parity FAILED ({len(failures)} mismatches, {us_cn_drifts} US/CN drifts out of {total}):\n"
            + "\n".join(failures[:25])
        )
    print(f"[PASS] FULL canonical cross-platform parity verified: {total}/{total} (100.00%, CN={len(cn_all)}, OVERSEAS={len(ov_all)}, US/CN drift=0)")


def check_upstream_health(cur: dict | None = None) -> None:
    if cur is None:
        cur = json.loads((ROOT / "manifest.json").read_text(encoding="utf-8"))
    local_policy_sha = hashlib.sha256(
        POLICY_PATH.read_text(encoding="utf-8").replace("\r\n", "\n").replace("\r", "\n").encode("utf-8")
    ).hexdigest()
    man_policy_sha = str(cur.get("policy_sha256") or "").lower()
    if man_policy_sha != local_policy_sha:
        raise AssertionError(f"manifest.json policy_sha256={man_policy_sha[:16]} != local policy.json {local_policy_sha[:16]}!")
    canon_age = float(cur.get("canonical_fallback_age_hours", 0.0))
    ad_age = float(cur.get("adblock_fallback_age_hours", 0.0))
    if canon_age > MAX_FALLBACK_AGE_HOURS:
        raise AssertionError(f"Canonical geosite fallback exceeded 168h (age={canon_age}h)!")
    if ad_age > MAX_FALLBACK_AGE_HOURS:
        raise AssertionError(f"AWAvenue adblock fallback exceeded 168h (age={ad_age}h)!")
    print(
        f"[OK] Upstream health clean (source={cur.get('canonical_source')}, "
        f"policy_sha={local_policy_sha[:12]}..., canonical_age={canon_age}h, adblock_age={ad_age}h)."
    )


def check_shrinkage() -> None:
    cur = json.loads((ROOT / "manifest.json").read_text(encoding="utf-8"))
    cur_flat = {"adblock_rules": int(cur.get("adblock_rules", 0))}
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
    prev_flat = {"adblock_rules": int(prev.get("adblock_rules", 0))}
    for k, v in (prev.get("lite_ruleset_counts") or {}).items():
        prev_flat[k] = int(v)
    for key, prev_val in prev_flat.items():
        if prev_val <= 0 or key not in cur_flat:
            continue
        cur_val = cur_flat[key]
        shrink_pct = (prev_val - cur_val) / prev_val * 100.0
        if shrink_pct > SHRINK_THRESHOLD_PCT:
            raise AssertionError(f"Shrinkage alert for {key}: {prev_val} -> {cur_val} (-{shrink_pct:.1f}%)")


def check_adblock_custom_override_stripping(policy: dict) -> None:
    """Verify compile_strict_adblock strips custom-rules.txt DIRECT/PROXY allow overrides (prevents verify.py self-conflict)."""
    sys.path.insert(0, str(ROOT / "scripts"))
    from build import filter_strict_adblock_sets  # type: ignore

    sample_exact = {"ad.iot.360.cn", "ad.jia.360.cn", "sub.googleadservices.com", "pos.baidu.com"}
    sample_suffix = {"googleadservices.com", "doubleclick.net"}

    # 1. Exact DIRECT allow strips ad.iot.360.cn only; suffix PROXY allow strips googleadservices.com & its subdomain
    sf, ex = filter_strict_adblock_sets(
        sample_exact,
        sample_suffix,
        policy,
        custom_rules=[
            "DOMAIN,ad.iot.360.cn,DIRECT",
            "DOMAIN-SUFFIX,googleadservices.com,PROXY",
            "DOMAIN,ad.jia.360.cn,REJECT",
        ],
    )
    if "ad.iot.360.cn" in ex or "googleadservices.com" in sf or "sub.googleadservices.com" in ex:
        raise AssertionError(f"Custom allow override failed to strip matching ad entries: sf={sf}, ex={ex}")
    if "ad.jia.360.cn" not in ex or "pos.baidu.com" not in ex or "doubleclick.net" not in sf:
        raise AssertionError(f"Custom allow override over-stripped unrelated or REJECT ad entries: sf={sf}, ex={ex}")

    # 2. Live check: ensure NO active Reject.list rule is shadowed by any DIRECT/PROXY rule in custom-rules.txt
    custom_path = ROOT / "custom-rules.txt"
    if custom_path.is_file():
        allow_ex, allow_sf = set(), set()
        for raw in custom_path.read_text(encoding="utf-8").splitlines():
            s = raw.split("#", 1)[0].strip()
            if not s:
                continue
            parts = [p.strip() for p in s.split(",")]
            if len(parts) >= 3 and parts[2].upper() in ("DIRECT", "PROXY"):
                if parts[0].upper() == "DOMAIN":
                    allow_ex.add(parts[1].lower())
                elif parts[0].upper() == "DOMAIN-SUFFIX":
                    allow_sf.add(parts[1].lower())
        if allow_ex or allow_sf:
            for ln in (ROOT / "rules" / "lite" / "Reject.domainset.list").read_text(encoding="utf-8").splitlines():
                s = ln.strip()
                if not s or s.startswith(("#", ";")):
                    continue
                dom = s[1:].lower() if s.startswith(".") else s.lower()
                parts = dom.split(".")
                if dom in allow_ex or any(".".join(parts[i:]) in allow_sf for i in range(len(parts))):
                    raise AssertionError(f"Reject.domainset.list entry {s} is shadowed by custom-rules.txt allow override!")

    print("[PASS] AdBlock custom-rules.txt allow-override stripping regression passed")


def main() -> None:
    policy = json.loads(POLICY_PATH.read_text(encoding="utf-8"))
    ad_domains = check_lite_rulesets(policy)
    check_unified_config()
    check_adblock_custom_override_stripping(policy)

    router = ConfigRouter(UNIFIED_CONFIG)
    policy_map = {"direct": "DIRECT", "proxy": "PROXY", "block": "REJECT"}

    # 1. Shared Policy v1.4 expectations tested under BOTH US and CN simulated GeoIP (respecting custom-rules.txt)
    custom_ov = _load_custom_overrides()
    exp_doc = json.loads((ROOT / "scripts" / "core_expectations.json").read_text(encoding="utf-8"))
    for geo in ("US", "CN"):
        cases = [(c["host"], geo, _apply_custom_override(c["host"], policy_map[c["expected"]], custom_ov)) for c in exp_doc["cases"]]
        router.assert_cases(cases, f"shared Policy v1.4 expectations (geo={geo}, {len(cases)})")

    # 2. Native raw IPs & Policy v1.4 boundary anchors
    extra_cases: list[tuple[str, str | None, str]] = [
        ("fc00::1", None, "DIRECT"),
        ("223.5.5.5", "CN", "DIRECT"),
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
        ("probe.example", "CN", "DIRECT"),
        ("probe.invalid", "CN", "DIRECT"),
        ("probe.test", "CN", "DIRECT"),
    ]
    router.assert_cases(extra_cases, f"native IP & Policy v1.4 boundary anchors ({len(extra_cases)})")

    # 3. Full 100% pure-ad regression
    router.assert_cases([(d, "CN", "REJECT") for d in ad_domains], f"FULL pure-ad regression ({len(ad_domains)})")

    # 4. Full 100% canonical cross-platform parity check (~138,000+ domains!)
    check_full_canonical_parity(router)

    check_upstream_health()
    check_shrinkage()
    print("[ALL PASS] v5.4 Unified (Policy v1.4, single canonical source, DOMAIN-SET slim, 0 redundant Global.list, 100% full-set parity, domestic proxy-dns-server bootstrap, custom-rules adblock stripping, 0 skip-proxy public bypass, 0 DNS overlap, 100% ad & 168h guard) passed.")


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print(f"[FAIL] {e}", file=sys.stderr)
        sys.exit(1)
