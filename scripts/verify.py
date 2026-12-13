#!/usr/bin/env python3
"""Strict post-build audit for all generated Shadowrocket configs and mirrored rulesets."""

from __future__ import annotations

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

RULESET_RE = re.compile(r"^RULE-SET,(https://[^,\s]+),([^,\s]+)")
IP_RULE_RE = re.compile(r"^(IP-CIDR|IP-CIDR6|IP6-CIDR|IP-ASN|GEOIP),", re.I)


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
        if IP_RULE_RE.match(s) and not has_no_resolve(s):
            raise AssertionError(f"IP rule missing no-resolve in {path.name}:{idx}: {s}")


def check_config(fname: str, expect_groups: bool, expect_ads: bool) -> None:
    path = ROOT / fname
    if not path.is_file():
        raise AssertionError(f"Missing output config: {fname}")
    text = path.read_text(encoding="utf-8")

    # 1. DNS hardening assertions
    required_snippets = [
        "dns-server = https://cloudflare-dns.com/dns-query#proxy,https://dns.google/dns-query#proxy",
        "direct-dns-server = https://dns.alidns.com/dns-query,https://doh.pub/dns-query",
        "proxy-dns-server = https://dns.alidns.com/dns-query,https://doh.pub/dns-query",
        "fallback-dns-server = https://dns.alidns.com/dns-query,https://doh.pub/dns-query",
        "dns-fallback-system = false",
        "allow-dns-all = false",
        "ipv6 = false",
        "100.64.0.0/10",
        "*.apple.com = server:system",
        "*.icloud.com = server:system",
        "FINAL,PROXY,force-remote-dns",
    ]
    for snip in required_snippets:
        if snip not in text:
            raise AssertionError(f"{fname} missing required hardening directive: {snip}")

    # 2. Check [Rule] and [Proxy Group]
    in_rule = False
    in_pg = False
    bare_geoip_count = 0
    ruleset_count = 0
    reject_count = 0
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
                url = m.group(1)
                if not url.startswith(REPO_RAW_PREFIX):
                    raise AssertionError(f"{fname}:{idx} references external RULE-SET: {url}")
                rel = url[len(REPO_RAW_PREFIX):]
                check_ruleset_file(ROOT / rel)
                ruleset_count += 1
                continue
            if ",REJECT" in s.upper():
                reject_count += 1
            if IP_RULE_RE.match(s):
                if s.upper() == "GEOIP,CN,DIRECT":
                    bare_geoip_count += 1
                elif not has_no_resolve(s):
                    raise AssertionError(f"{fname}:{idx} unguarded IP rule: {s}")

    if ruleset_count < 15:
        raise AssertionError(f"{fname} has too few RULE-SET entries: {ruleset_count}")
    if bare_geoip_count != 1:
        raise AssertionError(f"{fname} expected exactly 1 bare GEOIP,CN,DIRECT, got {bare_geoip_count}")
    if expect_groups and pg_count < 5:
        raise AssertionError(f"{fname} expected proxy groups, got {pg_count}")
    if not expect_groups and pg_count > 0:
        raise AssertionError(f"{fname} should not contain proxy groups, got {pg_count}")
    if expect_ads and reject_count < 500:
        raise AssertionError(f"{fname} expected adblock rules, got {reject_count}")
    if not expect_ads and reject_count > 0:
        raise AssertionError(f"{fname} base edition unexpectedly contains {reject_count} REJECT rules")

    print(f"[PASS] {fname}: rulesets={ruleset_count}, groups={pg_count}, ad_rules={reject_count}")


def main() -> None:
    for fname, exp_grp, exp_ad in CONFIGS:
        check_config(fname, exp_grp, exp_ad)
    print("[ALL PASS] DNS leak-prevention, self-hosted mirrors, and no-resolve checks passed.")


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print(f"[FAIL] {e}", file=sys.stderr)
        sys.exit(1)
