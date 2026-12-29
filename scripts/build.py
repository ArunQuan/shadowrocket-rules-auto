#!/usr/bin/env python3
"""Build the single unified Policy v1.1 Shadowrocket config (v5.1 Unified) from the single canonical geosite.dat.

Architecture (Policy v1.1 — Single Canonical Source):
  - Shared single source of truth:
      1. scripts/policy.json (byte-identical with ArunQuan/v2ray-rules-auto)
      2. Canonical compiled geosite.dat from ArunQuan/v2ray-rules-auto Releases (SHA-256 verified, cached locally in
         upstream/canonical-geosite.json.gz with 168h expiry & shrinkage guard)
      3. AWAvenue Only.Ads (cached locally in upstream/awavenue-only-ads.list with 168h expiry & shrinkage guard)
  - Zero third-party legacy rule scraping (no lowertop 34 lists, no ACL4SSR, no GFWList, no broad DOMAIN-KEYWORD).
  - Generates 1 unified config (lazy-dns-ad.conf, 0 policy groups, 0 background speed-test) referencing 6 clean,
    policy-free, ASCII-punycode Lite rulesets in exact Policy v1.1 priority order:
      1. Custom rules (custom-rules.txt; conflict-checked, aborts on contradiction)
      2. rules/lite/DirectPriority.list  (DIRECT) — EXACT geosite:private + private/CGNAT IPs + CN public DNS
      3. rules/lite/Reject.list          (REJECT) — 611 strict domestic + foreign pure ads (exact match with Windows)
      4. rules/lite/SteamDownloadCN.list (DIRECT) — ONLY 12 verified China Mainland Steam game content download hosts
      5. rules/lite/ProxyPriority.list   (PROXY)  — 4 fixed sites + Apple ALL + Microsoft ALL + Google ALL + Steam proxy + core overseas + explicit overseas IPs
      6. rules/lite/Global.list          (PROXY)  — EXACT OVERSEAS-STRICT complement (0 keywords, 0 cloud CIDRs)
      7. rules/lite/China.list           (DIRECT) — EXACT CN-STRICT (100% identical to Windows, 0 bare .cn, 0 overseas/parent overlap)
      8. GEOIP,CN,DIRECT,no-resolve               — ONLY native raw CN IPs (skips unknown public domains!)
      9. FINAL,PROXY,force-remote-dns             — unknown public domains (incl. unknown .cn) + overseas raw IPs -> PROXY
"""

from __future__ import annotations

import argparse
import gzip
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
CANONICAL_CACHE_PATH = UPSTREAM_CACHE_DIR / "canonical-geosite.json.gz"
AWAVENUE_CACHE_PATH = UPSTREAM_CACHE_DIR / "awavenue-only-ads.list"
POLICY_PATH = ROOT / "scripts" / "policy.json"
QR_DIR = ROOT / "qrcodes"
TMP_DIR = ROOT / "tmp"

ADBLOCK_HARD_MIN = 500
ADBLOCK_MAX_SHRINK_PCT = 20.0
MAX_FALLBACK_AGE_HOURS = 168.0

REPO_RAW_BASE = "https://raw.githubusercontent.com/ArunQuan/shadowrocket-rules-auto/main"
V2RAY_REPO = "ArunQuan/v2ray-rules-auto"
V2RAY_LATEST_API = f"https://api.github.com/repos/{V2RAY_REPO}/releases/latest"
V2RAY_LATEST_PAGE = f"https://github.com/{V2RAY_REPO}/releases/latest"
AWAVENUE_ONLY_ADS_RULESET = (
    "https://raw.githubusercontent.com/TG-Twilight/AWAvenue-Ads-Rule/main/Filters/"
    "AWAvenue-Ads-Rule-Surge-RULE-SET-Only.Ads.list"
)

PROXY_DOH = "https://1.1.1.1/dns-query#proxy,https://8.8.8.8/dns-query#proxy"
PROXY_FALLBACK_DOH = "https://8.8.8.8/dns-query#proxy,https://1.1.1.1/dns-query#proxy"
CN_DNS = "223.5.5.5,119.29.29.29"
# Used ONLY to resolve proxy server hostnames before the proxy tunnel connects (must work on China ISPs for domain nodes).
PROXY_BOOTSTRAP_DNS = CN_DNS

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

CN_DNS_DOMAIN_SUFFIXES = [
    "alidns.com",
    "doh.pub",
    "dot.pub",
    "onedns.net",
]

CN_DNS_DOMAIN_EXACT = [
    "doh.360.cn",
    "dot.360.cn",
    "sdns.360.cn",
]

CN_DNS_IP_RULESET_LINES = [
    "IP-CIDR,223.5.5.5/32,no-resolve",
    "IP-CIDR,223.6.6.6/32,no-resolve",
    "IP-CIDR6,2400:3200::1/128,no-resolve",
    "IP-CIDR6,2400:3200:baba::1/128,no-resolve",
    "IP-CIDR,119.29.29.29/32,no-resolve",
    "IP-CIDR,1.12.12.12/32,no-resolve",
    "IP-CIDR,120.53.53.53/32,no-resolve",
    "IP-CIDR6,2402:4e00::/128,no-resolve",
    "IP-CIDR6,2402:4e00:1::/128,no-resolve",
    "IP-CIDR,180.76.76.76/32,no-resolve",
    "IP-CIDR6,2400:da00::6666/128,no-resolve",
    "IP-CIDR,114.114.114.114/32,no-resolve",
    "IP-CIDR,114.114.115.115/32,no-resolve",
    "IP-CIDR,114.114.114.119/32,no-resolve",
    "IP-CIDR,114.114.115.119/32,no-resolve",
    "IP-CIDR,114.114.114.110/32,no-resolve",
    "IP-CIDR,114.114.115.110/32,no-resolve",
    "IP-CIDR,180.184.1.1/32,no-resolve",
    "IP-CIDR,180.184.2.2/32,no-resolve",
    "IP-CIDR,101.226.4.6/32,no-resolve",
    "IP-CIDR,218.30.118.6/32,no-resolve",
    "IP-CIDR,123.125.81.6/32,no-resolve",
    "IP-CIDR,140.207.198.6/32,no-resolve",
    "IP-CIDR,1.2.4.8/32,no-resolve",
    "IP-CIDR,210.2.4.8/32,no-resolve",
    "IP-CIDR,52.80.66.66/32,no-resolve",
    "IP-CIDR,117.50.22.22/32,no-resolve",
    "IP-CIDR6,2400:7fc0:849e:200::4/128,no-resolve",
    "IP-CIDR6,2404:c2c0:85d8:901::4/128,no-resolve",
    "IP-CIDR,117.50.10.10/32,no-resolve",
    "IP-CIDR,52.80.52.52/32,no-resolve",
    "IP-CIDR6,2400:7fc0:849e:200::8/128,no-resolve",
    "IP-CIDR6,2404:c2c0:85d8:901::8/128,no-resolve",
    "IP-CIDR,117.50.60.30/32,no-resolve",
    "IP-CIDR,52.80.60.30/32,no-resolve",
]

# Explicit non-shared overseas IP blocks (matches Windows Auto-v5.1)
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
DOMAIN_TOKEN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
IPV4_LITERAL_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")

TYPE_PLAIN = 0
TYPE_REGEX = 1
TYPE_DOMAIN = 2
TYPE_FULL = 3


def write_lf(path: Path, text: str) -> None:
    """Always emit LF line endings so Windows & Linux produce identical content hashes."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as f:
        f.write(text.replace("\r\n", "\n").replace("\r", "\n"))


def load_policy() -> dict:
    return json.loads(POLICY_PATH.read_text(encoding="utf-8"))


def norm_host(d: str) -> str:
    d = d.strip().rstrip(".").lower()
    if not d:
        return ""
    if not d.isascii():
        d = d.encode("idna").decode("ascii")
    return d


def is_valid_fqdn(val: str) -> bool:
    return bool(DOMAIN_TOKEN_RE.match(val)) and not bool(IPV4_LITERAL_RE.match(val))


def is_covered(domain: str, exact_set: set[str], suffix_set: set[str]) -> bool:
    d = domain.lower().strip(".")
    if d in exact_set or d in suffix_set:
        return True
    parts = d.split(".")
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


def ensure_ip_no_resolve(rule_line: str) -> tuple[str, bool]:
    s = rule_line.strip()
    if not IP_RULE_RE.match(s):
        return s, False
    parts = [p.strip() for p in s.split(",")]
    if any(p.lower() == "no-resolve" for p in parts[2:]):
        return ",".join(parts), False
    parts.append("no-resolve")
    return ",".join(parts), True


def fetch_bytes(url: str, retries: int = 3, timeout: int = 60, reject_html: bool = False) -> bytes:
    last_err: Exception | None = None
    for attempt in range(1, retries + 1):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "shadowrocket-rules-auto/5.1"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = resp.read()
            if reject_html:
                head = data[:300].decode("utf-8", errors="ignore").lower()
                if "<html" in head or "<!doctype html" in head:
                    raise RuntimeError(f"Unexpected HTML error page from {url}")
            return data
        except Exception as exc:
            last_err = exc
            if attempt < retries:
                time.sleep(2 * attempt)
    raise RuntimeError(f"Failed to fetch {url}: {last_err}")


def fetch_text(url: str, retries: int = 3) -> str:
    return fetch_bytes(url, retries=retries, timeout=30, reject_html=True).decode("utf-8", errors="replace")


# --- Pure-Python Protobuf Decoder for geosite.dat ---
def _read_varint(buf: bytes, pos: int) -> tuple[int, int]:
    val, shift = 0, 0
    while True:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7


def _iter_fields(buf: bytes, start: int, end: int):
    pos = start
    while pos < end:
        tag, pos = _read_varint(buf, pos)
        fn, wt = tag >> 3, tag & 7
        if wt == 0:
            v, pos = _read_varint(buf, pos)
            yield fn, wt, v
        elif wt == 2:
            ln, pos = _read_varint(buf, pos)
            yield fn, wt, (pos, pos + ln)
            pos += ln
        elif wt == 5:
            yield fn, wt, (pos, pos + 4)
            pos += 4
        elif wt == 1:
            yield fn, wt, (pos, pos + 8)
            pos += 8
        else:
            raise ValueError(f"Unsupported protobuf wire type: {wt}")


def decode_strict_categories(geosite_bytes: bytes) -> dict[str, dict[str, list[str]]]:
    """Extract PRIVATE, CN-STRICT, and OVERSEAS-STRICT from canonical geosite.dat."""
    wanted = {"private", "cn-strict", "overseas-strict"}
    out: dict[str, dict[str, list[str]]] = {}
    for fn, wt, val in _iter_fields(geosite_bytes, 0, len(geosite_bytes)):
        if fn != 1 or wt != 2:
            continue
        s, e = val
        code = ""
        dom_suffix: list[str] = []
        dom_exact: list[str] = []
        for fn2, wt2, val2 in _iter_fields(geosite_bytes, s, e):
            if fn2 == 1 and wt2 == 2:
                code = geosite_bytes[val2[0]:val2[1]].decode("utf-8").lower()
            elif fn2 == 2 and wt2 == 2 and code in wanted:
                ds, de = val2
                dtype, dval = 0, ""
                for fn3, wt3, val3 in _iter_fields(geosite_bytes, ds, de):
                    if fn3 == 1 and wt3 == 0:
                        dtype = val3
                    elif fn3 == 2 and wt3 == 2:
                        dval = norm_host(geosite_bytes[val3[0]:val3[1]].decode("utf-8"))
                if not dval or IPV4_LITERAL_RE.match(dval):
                    continue
                if dtype == TYPE_DOMAIN:
                    if "." in dval or (code == "private" and dval in PRIVATE_ALLOWED_SINGLE_LABELS):
                        dom_suffix.append(dval)
                elif dtype == TYPE_FULL:
                    if "." in dval or (code == "private" and dval in PRIVATE_ALLOWED_SINGLE_LABELS):
                        dom_exact.append(dval)
        if code in wanted:
            out[code] = {
                "suffix": sorted(set(dom_suffix)),
                "exact": sorted(set(dom_exact)),
            }
    missing = wanted - set(out)
    if missing:
        raise RuntimeError(f"Canonical geosite.dat missing required categories: {sorted(missing)}")
    if len(out["cn-strict"]["suffix"]) + len(out["cn-strict"]["exact"]) < 50_000:
        raise RuntimeError(f"Canonical CN-STRICT suspiciously small: {len(out['cn-strict']['suffix'])}")
    if len(out["overseas-strict"]["suffix"]) + len(out["overseas-strict"]["exact"]) < 20_000:
        raise RuntimeError(f"Canonical OVERSEAS-STRICT suspiciously small: {len(out['overseas-strict']['suffix'])}")
    return out


def resolve_v2ray_latest_release_tag() -> str:
    try:
        rel = json.loads(fetch_bytes(V2RAY_LATEST_API, retries=2, timeout=25, reject_html=True).decode("utf-8"))
        if rel.get("tag_name"):
            return str(rel["tag_name"])
    except Exception:
        pass
    req = urllib.request.Request(V2RAY_LATEST_PAGE, headers={"User-Agent": "shadowrocket-rules-auto/5.1"})

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    opener = urllib.request.build_opener(_NoRedirect)
    try:
        opener.open(req, timeout=25)
    except urllib.error.HTTPError as e:
        loc = e.headers.get("Location", "")
        m = re.search(r"/releases/tag/([^/?#]+)", loc)
        if m:
            return m.group(1)
    raise RuntimeError(f"Unable to resolve latest release tag from {V2RAY_REPO}")


class PolicyMismatchError(RuntimeError):
    """Raised when remote Release or local cache policy_sha256 disagrees with scripts/policy.json (NEVER fall back)."""


def compute_policy_sha256() -> str:
    """Compute LF-normalized SHA-256 of scripts/policy.json so Windows CRLF and Linux LF always match."""
    norm = POLICY_PATH.read_text(encoding="utf-8").replace("\r\n", "\n").replace("\r", "\n").encode("utf-8")
    return hashlib.sha256(norm).hexdigest()


def load_canonical_geosite(
    policy_sha: str,
    local_dat: Path | None = None,
) -> tuple[dict, bool]:
    """Load canonical PRIVATE/CN-STRICT/OVERSEAS-STRICT from local dat, pinned v2ray-rules-auto Release, or compatible cache.

    CRITICAL SAFETY INVARIANT:
      - If remote Release policy_sha256 != local policy_sha -> ABORT immediately (NEVER fall back to stale cache).
      - On genuine network outage, ONLY reuse upstream/canonical-geosite.json.gz if cached policy_sha256 == local policy_sha!
    """
    UPSTREAM_CACHE_DIR.mkdir(parents=True, exist_ok=True)
    if local_dat is not None:
        raw = local_dat.read_bytes()
        sha = hashlib.sha256(raw).hexdigest()
        cats = decode_strict_categories(raw)
        payload = {
            "source": f"local:{local_dat.name}",
            "release_tag": "local-build",
            "geosite_sha256": sha,
            "policy_sha256": policy_sha,
            "categories": cats,
        }
        CANONICAL_CACHE_PATH.write_bytes(
            gzip.compress(json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8"), mtime=0)
        )
        print(
            f"[OK] Decoded local canonical geosite.dat (sha256={sha[:16]}...): "
            f"PRIVATE={len(cats['private']['suffix'])+len(cats['private']['exact'])}, "
            f"CN-STRICT={len(cats['cn-strict']['suffix'])+len(cats['cn-strict']['exact'])}, "
            f"OVERSEAS-STRICT={len(cats['overseas-strict']['suffix'])+len(cats['overseas-strict']['exact'])}"
        )
        return payload, False

    try:
        tag = resolve_v2ray_latest_release_tag()
        base = f"https://github.com/{V2RAY_REPO}/releases/download/{tag}"
        manifest = json.loads(fetch_bytes(f"{base}/manifest.json", retries=3, timeout=30, reject_html=True).decode("utf-8"))
        remote_policy_sha = str(manifest.get("policy_sha256") or "").lower()
        if not remote_policy_sha or remote_policy_sha != policy_sha.lower():
            raise PolicyMismatchError(
                f"POLICY_SHA256_MISMATCH: {V2RAY_REPO} release {tag} policy_sha256={remote_policy_sha[:16] or 'missing'} "
                f"!= local policy.json {policy_sha[:16]}; refusing to build or reuse incompatible cache!"
            )

        dat_bytes = fetch_bytes(f"{base}/geosite.dat", retries=3, timeout=90, reject_html=False)
        sha_txt = fetch_text(f"{base}/geosite.dat.sha256sum", retries=3).strip().split()[0].lower()
        actual_sha = hashlib.sha256(dat_bytes).hexdigest().lower()
        if actual_sha != sha_txt:
            raise RuntimeError(f"Canonical geosite.dat SHA-256 mismatch: expected={sha_txt} actual={actual_sha}")

        cats = decode_strict_categories(dat_bytes)
        payload = {
            "source": f"{V2RAY_REPO}@{tag}",
            "release_tag": tag,
            "geosite_sha256": actual_sha,
            "policy_sha256": remote_policy_sha,
            "categories": cats,
        }
        CANONICAL_CACHE_PATH.write_bytes(
            gzip.compress(json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8"), mtime=0)
        )
        print(
            f"[OK] Synced canonical {V2RAY_REPO}@{tag} (sha256={actual_sha[:16]}...): "
            f"PRIVATE={len(cats['private']['suffix'])+len(cats['private']['exact'])}, "
            f"CN-STRICT={len(cats['cn-strict']['suffix'])+len(cats['cn-strict']['exact'])}, "
            f"OVERSEAS-STRICT={len(cats['overseas-strict']['suffix'])+len(cats['overseas-strict']['exact'])}"
        )
        return payload, False
    except PolicyMismatchError:
        raise
    except Exception as exc:
        print(f"[WARN] Network/upstream error fetching canonical geosite.dat ({exc}); checking compatible local cache...")
        if CANONICAL_CACHE_PATH.is_file():
            with gzip.open(CANONICAL_CACHE_PATH, "rt", encoding="utf-8") as gz:
                cached = json.load(gz)
            cached_policy_sha = str(cached.get("policy_sha256") or "").lower()
            if cached_policy_sha != policy_sha.lower():
                raise PolicyMismatchError(
                    f"INCOMPATIBLE_CACHE_REFUSED: local canonical cache policy_sha256={cached_policy_sha[:16] or 'missing'} "
                    f"!= current policy.json {policy_sha[:16]}; refusing to reuse stale cache!"
                )
            cats = cached.get("categories") or {}
            if len((cats.get("cn-strict") or {}).get("suffix", [])) >= 50_000:
                print(
                    f"[WARN] Reusing policy-verified local canonical cache ({cached.get('source')}, "
                    f"policy_sha={cached_policy_sha[:12]}..., CN-STRICT={len(cats['cn-strict']['suffix'])+len(cats['cn-strict']['exact'])})."
                )
                return cached, True
        raise


def _parse_awavenue_text(txt: str) -> tuple[set[str], set[str]]:
    exact: set[str] = set()
    suffix: set[str] = set()
    for raw in txt.replace("\r\n", "\n").splitlines():
        s = raw.strip()
        if not s or s.startswith(("#", ";")):
            continue
        parts = [p.strip() for p in s.split(",")]
        if len(parts) < 2:
            continue
        rtype = parts[0].upper()
        val = norm_host(parts[1])
        if not is_valid_fqdn(val):
            continue
        if rtype == "DOMAIN":
            exact.add(val)
        elif rtype == "DOMAIN-SUFFIX":
            suffix.add(val)
    return exact, suffix


def filter_strict_adblock_sets(
    exact_set: set[str],
    suffix_set: set[str],
    policy: dict,
    custom_rules: list[str] | None = None,
) -> tuple[list[str], list[str]]:
    """Pure filter removing protected functional domains AND custom-rules.txt DIRECT/PROXY allow overrides."""
    ad_cfg = policy["adblock"]
    protected_exact = {norm_host(d) for d in ad_cfg["protected_exact"]}
    protected_suffixes = tuple(norm_host(d) for d in ad_cfg["protected_suffixes"])
    protected_substrings = tuple(d.lower() for d in ad_cfg["protected_substrings"])

    def _is_protected(d: str) -> bool:
        if d in protected_exact:
            return True
        if any(d == s or d.endswith("." + s) for s in protected_suffixes):
            return True
        return any(sub in d for sub in protected_substrings)

    override_exact: set[str] = set()
    override_suffix: set[str] = set()
    for rule in custom_rules or ():
        parts = [p.strip() for p in rule.split("#", 1)[0].split(",")]
        if len(parts) < 3:
            continue
        rtype, val, pol = parts[0].upper(), norm_host(parts[1]), parts[2].upper()
        if pol not in ("DIRECT", "PROXY") or not is_valid_fqdn(val):
            continue
        if rtype == "DOMAIN":
            override_exact.add(val)
        elif rtype == "DOMAIN-SUFFIX":
            override_suffix.add(val)

    def _is_user_overridden(d: str) -> bool:
        return d in override_exact or is_covered(d, set(), override_suffix)

    clean_suffix = {
        d for d in suffix_set
        if not _is_protected(d) and not _is_user_overridden(d)
    }
    collapsed_suffix = collapse_subdomains(clean_suffix)
    collapsed_suffix_set = set(collapsed_suffix)

    clean_exact = sorted(
        d for d in exact_set
        if not _is_protected(d)
        and not _is_user_overridden(d)
        and not is_covered(d, set(), collapsed_suffix_set)
    )
    return collapsed_suffix, clean_exact


def compile_strict_adblock(
    policy: dict,
    prev_ad_count: int,
    custom_rules: list[str] | None = None,
) -> tuple[list[str], bool]:
    """Compile exact same surgical domestic + foreign pure-ad rules as v2ray-rules-auto (respecting custom allow overrides)."""
    ad_cfg = policy["adblock"]
    suffix_set: set[str] = {norm_host(d) for d in ad_cfg["strict_foreign_ad_suffixes"]}
    exact_set: set[str] = {norm_host(d) for d in ad_cfg["strict_cn_ad_fallback_exact"]}

    used_fallback = False
    try:
        txt = fetch_text(AWAVENUE_ONLY_ADS_RULESET)
        ex, sf = _parse_awavenue_text(txt)
        if len(ex) + len(sf) < 450:
            raise RuntimeError(f"Upstream AWAvenue Only.Ads suspiciously small ({len(ex) + len(sf)})")
        write_lf(AWAVENUE_CACHE_PATH, txt)
        exact_set |= ex
        suffix_set |= sf
    except Exception as exc:
        used_fallback = True
        print(f"[WARN] Could not fetch valid AWAvenue Only.Ads ({exc}); checking local verified cache...")
        if AWAVENUE_CACHE_PATH.is_file():
            ex, sf = _parse_awavenue_text(AWAVENUE_CACHE_PATH.read_text(encoding="utf-8", errors="replace"))
            if len(ex) + len(sf) >= 450:
                exact_set |= ex
                suffix_set |= sf

    collapsed_suffix, clean_exact = filter_strict_adblock_sets(
        exact_set,
        suffix_set,
        policy,
        custom_rules=custom_rules,
    )
    # Shadowrocket native DOMAIN-SET format: `.domain` matches domain + subdomains; `domain` matches exact host only
    compiled = [f".{d}" for d in collapsed_suffix] + list(clean_exact)

    if len(compiled) < ADBLOCK_HARD_MIN:
        raise RuntimeError(f"AdBlock count {len(compiled)} fell below hard minimum {ADBLOCK_HARD_MIN}!")
    if prev_ad_count >= ADBLOCK_HARD_MIN:
        shrink_pct = (prev_ad_count - len(compiled)) / prev_ad_count * 100.0
        if shrink_pct > ADBLOCK_MAX_SHRINK_PCT:
            raise RuntimeError(f"AdBlock shrank abnormally: {prev_ad_count} -> {len(compiled)} (-{shrink_pct:.1f}%)!")

    print(f"[OK] Compiled {len(compiled)} surgical pure-ad rules ({len(collapsed_suffix)} suffix + {len(clean_exact)} exact, fallback={used_fallback}).")
    return compiled, used_fallback


def load_custom_rules(cn_strict_suffixes: set[str] | None = None) -> list[str]:
    """Load & strictly validate custom-rules.txt:
    - Contradictory policies for same target -> abort.
    - PROXY rules strictly limited to verifiable DOMAIN / DOMAIN-SUFFIX (no DOMAIN-KEYWORD/WILDCARD/URL-REGEX/bare TLD).
    - PROXY subdomains under broad CN-STRICT domestic parents -> abort (CUSTOM_PROXY_DNS_CONFLICT) to match Windows.
    """
    path = ROOT / "custom-rules.txt"
    if not path.is_file():
        return []
    out: list[str] = []
    seen_targets: dict[str, tuple[str, str]] = {}
    conflicts: list[str] = []
    syntax_errs: list[str] = []
    dns_leaks: list[str] = []
    for idx, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        s = raw.split("#", 1)[0].strip()
        if not s:
            continue
        fixed, _ = ensure_ip_no_resolve(s)
        parts = [p.strip() for p in fixed.split(",")]
        if len(parts) < 3:
            syntax_errs.append(f"  line {idx}: {s!r} (expected TYPE,TARGET,POLICY)")
            continue
        rtype = parts[0].upper()
        val_raw = parts[1].strip()
        pol = parts[2].upper()
        if pol == "PROXY":
            if rtype not in ("DOMAIN", "DOMAIN-SUFFIX"):
                syntax_errs.append(
                    f"  line {idx}: {s!r} (custom PROXY rules strictly limited to DOMAIN or DOMAIN-SUFFIX; "
                    "DOMAIN-KEYWORD/WILDCARD/URL-REGEX/etc. forbidden)"
                )
                continue
            if "*" in val_raw or "/" in val_raw or " " in val_raw:
                syntax_errs.append(f"  line {idx}: {s!r} (wildcards/CIDRs/spaces forbidden)")
                continue
            target = norm_host(val_raw)
            if not is_valid_fqdn(target):
                syntax_errs.append(f"  line {idx}: {s!r} (must be a valid multi-label FQDN)")
                continue
            fixed = f"{rtype},{target},PROXY"
            if cn_strict_suffixes:
                tparts = target.split(".")
                strict_parents = [".".join(tparts[i:]) for i in range(1, len(tparts))]
                hit = [p for p in strict_parents if p in cn_strict_suffixes]
                if hit:
                    dns_leaks.append(f"  {fixed} is a subdomain of CN-STRICT domestic parent {hit[0]}")
        else:
            target = norm_host(val_raw) if rtype in ("DOMAIN", "DOMAIN-SUFFIX") else val_raw.lower()
        if target in seen_targets and seen_targets[target][0] != pol:
            conflicts.append(f"  {target}: {seen_targets[target][1]} <-> {fixed}")
        else:
            seen_targets[target] = (pol, fixed)
        out.append(fixed)
    if syntax_errs:
        raise RuntimeError(
            "INVALID_CUSTOM_PROXY_SYNTAX: custom-rules.txt contains unsupported/unverifiable custom PROXY rules:\n"
            + "\n".join(syntax_errs)
        )
    if conflicts:
        raise RuntimeError("Conflicting rules in custom-rules.txt (aborting build):\n" + "\n".join(conflicts))
    if dns_leaks:
        raise RuntimeError(
            "CUSTOM_PROXY_DNS_CONFLICT: custom-rules.txt PROXY entry falls under a CN-STRICT domestic parent:\n"
            + "\n".join(dns_leaks)
        )
    return out


def build_lite_rulesets(policy: dict, canonical: dict, ad_rules: list[str]) -> dict[str, int]:
    """Emit 5 slim canonical Policy v1.4 tables (DOMAIN-SET for pure-domain tables, zero redundant Global.list)."""
    LITE_RULES_DIR.mkdir(parents=True, exist_ok=True)
    # Remove superseded v5.3 RULE-SET files (including 100% redundant 27k-line Global.list)
    for legacy_name in ("Global.list", "Reject.list", "SteamDownloadCN.list", "China.list"):
        legacy_path = LITE_RULES_DIR / legacy_name
        if legacy_path.is_file():
            legacy_path.unlink()

    cats = canonical["categories"]
    counts: dict[str, int] = {}

    # Layer 2: DirectPriority.list (RULE-SET) — EXACT geosite:private + private/CGNAT IPs + CN public DNS (synced with Windows)
    priv_suffix = sorted(
        set(cats["private"]["suffix"])
        | {norm_host(h[2:]) for h in policy["lan_local_hosts"] if h.startswith("*.")}
        | {norm_host(d) for d in CN_DNS_DOMAIN_SUFFIXES}
    )
    priv_suffix_set = set(priv_suffix)
    priv_exact = sorted(
        d for d in (
            set(cats["private"]["exact"])
            | {norm_host(h) for h in policy["lan_local_hosts"] if not h.startswith("*.")}
            | {norm_host(d) for d in CN_DNS_DOMAIN_EXACT}
        )
        if not is_covered(d, set(), priv_suffix_set)
    )
    dp_lines = (
        list(PRIVATE_IP_RULESET_LINES)
        + list(CN_DNS_IP_RULESET_LINES)
        + [f"DOMAIN-SUFFIX,{d}" for d in priv_suffix]
        + [f"DOMAIN,{d}" for d in priv_exact]
    )
    write_lf(
        LITE_RULES_DIR / "DirectPriority.list",
        "\n".join([
            f"# rules/lite/DirectPriority.list — Policy v{policy['policy_version']} Layer 2 (RULE-SET DIRECT: Exact geosite:private + private/CGNAT IPs + CN public DNS)",
            f"# Total rules: {len(dp_lines)}",
        ] + dp_lines) + "\n",
    )
    counts["DirectPriority"] = len(dp_lines)

    # Layer 3: Reject.domainset.list (DOMAIN-SET) — strict domestic + foreign pure ads (exact match with Windows)
    write_lf(
        LITE_RULES_DIR / "Reject.domainset.list",
        "\n".join([
            f"# rules/lite/Reject.domainset.list — Policy v{policy['policy_version']} Layer 3 (DOMAIN-SET REJECT: Strict domestic + foreign pure ads)",
            f"# Total rules: {len(ad_rules)}",
        ] + ad_rules) + "\n",
    )
    counts["Reject"] = len(ad_rules)

    # Layer 4: SteamDownloadCN.domainset.list (DOMAIN-SET) — 12 verified exact China Mainland Steam game content download hosts ONLY
    steam_dl_hosts = [norm_host(x["host"]) for x in policy["steam_cn_download_hosts"]]
    steam_dl_set = set(steam_dl_hosts)
    write_lf(
        LITE_RULES_DIR / "SteamDownloadCN.domainset.list",
        "\n".join([
            f"# rules/lite/SteamDownloadCN.domainset.list — Policy v{policy['policy_version']} Layer 4 (DOMAIN-SET DIRECT: Verified China Mainland Steam downloads ONLY)",
            f"# Total rules: {len(steam_dl_hosts)}",
        ] + steam_dl_hosts) + "\n",
    )
    counts["SteamDownloadCN"] = len(steam_dl_hosts)

    # Layer 5 + 6a: ProxyPriority.list (RULE-SET) — 4 Fixed + Apple ALL + Microsoft ALL + Google ALL + Steam Proxy + Core Overseas + Explicit Overseas IPs
    pp_suffix_raw: set[str] = set()
    pp_exact_raw: set[str] = set()
    for h in policy["four_fixed_overseas"]:
        pp_exact_raw.add(norm_host(h))
    for key in (
        "apple_force_proxy_suffixes",
        "microsoft_force_proxy_suffixes",
        "google_force_proxy_suffixes",
        "steam_overseas_and_core_proxy_suffixes",
        "tiktok_overseas_suffixes",
        "overseas_core_supplement_suffixes",
    ):
        for d in policy[key]:
            pp_suffix_raw.add(norm_host(d))
    for key in (
        "apple_force_proxy_exact",
        "microsoft_force_proxy_exact",
        "steam_overseas_and_core_proxy_exact",
        "overseas_core_supplement_exact",
    ):
        for d in policy[key]:
            pp_exact_raw.add(norm_host(d))

    pp_suffix = collapse_subdomains({d for d in pp_suffix_raw if is_valid_fqdn(d) and d not in steam_dl_set})
    pp_suffix_set = set(pp_suffix)
    pp_exact = sorted(
        d for d in pp_exact_raw
        if is_valid_fqdn(d) and d not in steam_dl_set and not is_covered(d, set(), pp_suffix_set)
    )
    pp_lines = (
        [f"DOMAIN-SUFFIX,{d}" for d in pp_suffix]
        + [f"DOMAIN,{d}" for d in pp_exact]
        + list(EXPLICIT_OVERSEAS_IP_LINES)
    )
    write_lf(
        LITE_RULES_DIR / "ProxyPriority.list",
        "\n".join([
            f"# rules/lite/ProxyPriority.list — Policy v{policy['policy_version']} Layers 5+6a (RULE-SET PROXY: 4 Fixed + Apple + Microsoft + Google + Steam + Core Overseas + Explicit Overseas IPs)",
            f"# Total rules: {len(pp_lines)}",
        ] + pp_lines) + "\n",
    )
    counts["ProxyPriority"] = len(pp_lines)

    # Layer 6: China.domainset.list (DOMAIN-SET) — EXACT CN-STRICT from canonical geosite.dat (0 bare .cn, 0 overseas overlap;
    # all OVERSEAS-STRICT domains naturally hit FINAL,PROXY,force-remote-dns without loading a redundant 27k-line Global.list!)
    cn_suffix = [d for d in cats["cn-strict"]["suffix"] if is_valid_fqdn(d)]
    cn_exact = [d for d in cats["cn-strict"]["exact"] if is_valid_fqdn(d)]
    cn_lines = [f".{d}" for d in cn_suffix] + cn_exact
    write_lf(
        LITE_RULES_DIR / "China.domainset.list",
        "\n".join([
            f"# rules/lite/China.domainset.list — Policy v{policy['policy_version']} Layer 6 (DOMAIN-SET DIRECT: Canonical CN-STRICT from {canonical['source']}; 0 bare .cn, 0 overseas overlap)",
            f"# Total rules: {len(cn_lines)}",
        ] + cn_lines) + "\n",
    )
    counts["China"] = len(cn_lines)
    return counts


def build_unified_config(custom_rules: list[str], policy: dict) -> str:
    """Emit clean self-contained Shadowrocket Policy v1.4 slim DOMAIN-SET config."""
    lan_hosts = list(policy["lan_local_hosts"])
    skip_proxy = [
        "192.168.0.0/16",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "100.64.0.0/10",
        "localhost",
        "*.local",
        *lan_hosts,
    ]
    skip_proxy_dedup = list(dict.fromkeys(skip_proxy))

    lines = [
        "# ============================================================",
        f"# shadowrocket-rules-auto (v5.4 Unified · Policy v{policy['policy_version']}) — 严格海外优先·双端同源·DOMAIN-SET低内存·Steam国内下载例外",
        "# Generated automatically by GitHub Actions from ArunQuan/v2ray-rules-auto canonical geosite.dat",
        "# Priority: Custom -> Local LAN (RULE-SET) -> Pure Ads (DOMAIN-SET) -> Steam CN Downloads (DOMAIN-SET) ->",
        "#           4 Fixed + Apple/MS/Google/Steam/Overseas (RULE-SET) -> China CN-STRICT (DOMAIN-SET) ->",
        "#           Native CN IP (GEOIP,CN,no-resolve) -> Overseas & Unknown Domains Final (PROXY,force-remote-dns)",
        "# DNS: Ali/Tencent for confirmed CN-STRICT, Steam CN downloads & proxy-node bootstrap ONLY; #proxy DoH for overseas & unknown (0 fallback)",
        "# Apple/Microsoft/Google: ALL via PROXY (0 Apple bypass in [Host]/skip-proxy/DirectPriority)",
        "# ============================================================",
        "[General]",
        f"skip-proxy = {','.join(skip_proxy_dedup)}",
        "tun-excluded-routes = 10.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24, 192.88.99.0/24, 192.168.0.0/16, 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/4, 255.255.255.255/32, 239.255.255.250/32, ff02::fb/128, 100.64.0.0/10",
        f"dns-server = {PROXY_DOH}",
        f"direct-dns-server = {CN_DNS}",
        f"proxy-dns-server = {PROXY_BOOTSTRAP_DNS}",
        f"fallback-dns-server = {PROXY_FALLBACK_DOH}",
        "dns-fallback-system = false",
        "dns-direct-system = false",
        "dns-direct-fallback-proxy = true",
        "private-ip-answer = true",
        "allow-dns-svcb = false",
        "hijack-dns = 8.8.8.8:53,8.8.4.4:53,1.1.1.1:53,1.0.0.1:53",
        "block-quic = all-proxy",
        "udp-policy-not-supported-behaviour = REJECT",
        "icmp-auto-reply = true",
        "always-reject-url-rewrite = false",
        "stun-response-ip = 1.1.1.1",
        "stun-response-ipv6 = ::1",
        "ipv6 = false",
        "prefer-ipv6 = false",
        "",
        "[Proxy]",
        "# Add or subscribe proxy nodes directly in Shadowrocket.",
        "",
        "[Rule]",
    ]
    if custom_rules:
        lines.append("# --- 1. Exact Custom Overrides (custom-rules.txt) ---")
        lines.extend(custom_rules)
    lines.extend([
        "# --- 2. Local Devices (Exact geosite:private), Private/CGNAT IPs & CN Public DNS ---",
        f"RULE-SET,{REPO_RAW_BASE}/rules/lite/DirectPriority.list,DIRECT",
        "# --- 3. Strict Domestic & Foreign Pure-Ad Block (DOMAIN-SET for low iOS memory) ---",
        f"DOMAIN-SET,{REPO_RAW_BASE}/rules/lite/Reject.domainset.list,REJECT",
        "# --- 4. Sole Overseas Download Exception: Verified Steam China Mainland Game Content Downloads ---",
        f"DOMAIN-SET,{REPO_RAW_BASE}/rules/lite/SteamDownloadCN.domainset.list,DIRECT",
        "# --- 5. Four Fixed Sites, Apple ALL, Microsoft ALL, Google ALL, Steam Proxy, Core Overseas & Explicit Overseas IPs ---",
        f"RULE-SET,{REPO_RAW_BASE}/rules/lite/ProxyPriority.list,PROXY",
        "# --- 6. Canonical CN-STRICT Domestic Allowlist (DOMAIN-SET; 0 Bare .cn, 0 Overseas Overlap) ---",
        f"DOMAIN-SET,{REPO_RAW_BASE}/rules/lite/China.domainset.list,DIRECT",
        "# --- 7 & 8. Native Raw CN IP Independent Check (no-resolve skips domains!) & Overseas/Unknown Final ---",
        "GEOIP,CN,DIRECT,no-resolve",
        "FINAL,PROXY,force-remote-dns",
        "",
        "[Host]",
        "localhost = 127.0.0.1",
        *[f"{h} = server:system" for h in lan_hosts],
        "",
        "[URL Rewrite]",
        "# Kept empty by default (no HTTPS decryption required).",
        "",
        "[MITM]",
        "# Kept empty by default (no HTTPS decryption required).",
        "",
    ])
    return "\n".join(lines)


def generate_qrcode(fname: str) -> None:
    qr_path = QR_DIR / f"{fname.replace('.conf', '')}.png"
    if qr_path.is_file():
        return
    try:
        import qrcode  # type: ignore
    except ImportError:
        print("[WARN] qrcode package not installed; skipping QR PNG generation.")
        return
    QR_DIR.mkdir(parents=True, exist_ok=True)
    img = qrcode.make(f"{REPO_RAW_BASE}/{fname}")
    img.save(qr_path)
    print(f"[OK] Generated QR code: {qr_path.relative_to(ROOT)}")


def _calc_age_hours(first_fail_iso: str | None, now_dt: datetime) -> float:
    if not first_fail_iso:
        return 0.0
    try:
        dt = datetime.strptime(first_fail_iso, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        return round(max(0.0, (now_dt - dt).total_seconds() / 3600.0), 2)
    except Exception:
        return 0.0


def main() -> None:
    parser = argparse.ArgumentParser(description="Build single-source Policy v1.4 Shadowrocket v5.4 Unified config")
    parser.add_argument("--geosite-dat", type=Path, default=None, help="Use local canonical geosite.dat instead of downloading")
    args = parser.parse_args()

    TMP_DIR.mkdir(parents=True, exist_ok=True)
    policy = load_policy()
    policy_sha = compute_policy_sha256()

    prev_manifest_path = ROOT / "manifest.json"
    prev_data: dict = {}
    if prev_manifest_path.is_file():
        prev_text = prev_manifest_path.read_text(encoding="utf-8")
        write_lf(TMP_DIR / "prev_manifest.json", prev_text)
        try:
            prev_data = json.loads(prev_text)
        except Exception:
            prev_data = {}

    canonical, canonical_fallback = load_canonical_geosite(
        policy_sha=policy_sha,
        local_dat=args.geosite_dat,
    )
    cn_strict_suffixes = set(canonical["categories"]["cn-strict"]["suffix"])
    custom_rules = load_custom_rules(cn_strict_suffixes=cn_strict_suffixes)
    prev_ad_count = int(prev_data.get("adblock_rules", 0))
    ad_rules, ad_fallback = compile_strict_adblock(policy, prev_ad_count, custom_rules=custom_rules)

    lite_counts = build_lite_rulesets(policy, canonical, ad_rules)
    print(f"[OK] Built 5 slim canonical Policy v{policy['policy_version']} Lite rulesets in rules/lite/: {lite_counts}")

    conf_text = build_unified_config(custom_rules, policy)
    write_lf(ROOT / "lazy-dns-ad.conf", conf_text)
    print(f"[OK] Wrote unified lazy-dns-ad.conf ({len(conf_text.splitlines())} lines, {len(conf_text.encode('utf-8')) / 1024:.1f}KB)")
    generate_qrcode("lazy-dns-ad.conf")

    # Compute LF-normalized content fingerprint for zero no-op daily commits
    fp_hasher = hashlib.sha256()
    for rel in [
        "lazy-dns-ad.conf",
        "rules/lite/DirectPriority.list",
        "rules/lite/Reject.domainset.list",
        "rules/lite/SteamDownloadCN.domainset.list",
        "rules/lite/ProxyPriority.list",
        "rules/lite/China.domainset.list",
    ]:
        norm_bytes = (ROOT / rel).read_text(encoding="utf-8").replace("\r\n", "\n").encode("utf-8")
        fp_hasher.update(rel.encode("utf-8") + b"\0" + norm_bytes + b"\0")
    content_fp = fp_hasher.hexdigest()

    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    if canonical_fallback:
        canon_first_fail = prev_data.get("canonical_first_failure_at") or now_iso
        canon_age = _calc_age_hours(canon_first_fail, now_dt)
        canon_last_ok = prev_data.get("canonical_last_success_at") or now_iso
    else:
        canon_first_fail = None
        canon_age = 0.0
        canon_last_ok = now_iso

    if ad_fallback:
        ad_first_fail = prev_data.get("adblock_first_failure_at") or now_iso
        ad_age = _calc_age_hours(ad_first_fail, now_dt)
        ad_last_ok = prev_data.get("adblock_last_success_at") or now_iso
    else:
        ad_first_fail = None
        ad_age = 0.0
        ad_last_ok = now_iso

    all_healthy = (not canonical_fallback) and (not ad_fallback)
    unchanged_and_clean = (
        all_healthy
        and prev_data.get("schema_version") == 11
        and prev_data.get("content_fingerprint") == content_fp
        and prev_data.get("canonical_first_failure_at") is None
        and prev_data.get("adblock_first_failure_at") is None
        and prev_data.get("canonical_geosite_sha256") == canonical["geosite_sha256"]
    )
    if unchanged_and_clean:
        print("[OK] All upstreams healthy & LF fingerprint unchanged; keeping manifest.json untouched (0 no-op commits).")
    else:
        manifest = {
            "schema_version": 11,
            "version": "v5.4 Unified",
            "policy_version": policy["policy_version"],
            "policy_sha256": policy_sha,
            "canonical_source": canonical["source"],
            "canonical_release_tag": canonical["release_tag"],
            "canonical_geosite_sha256": canonical["geosite_sha256"],
            "content_fingerprint": content_fp,
            "last_success_at": now_iso if all_healthy else (prev_data.get("last_success_at") or now_iso),
            "canonical_last_success_at": canon_last_ok,
            "canonical_first_failure_at": canon_first_fail,
            "canonical_fallback_age_hours": canon_age,
            "adblock_last_success_at": ad_last_ok,
            "adblock_first_failure_at": ad_first_fail,
            "adblock_fallback_age_hours": ad_age,
            "adblock_rules": len(ad_rules),
            "lite_ruleset_counts": lite_counts,
        }
        write_lf(prev_manifest_path, json.dumps(manifest, ensure_ascii=False, indent=2) + "\n")

    print(f"[DONE] Build v5.4 Unified (Policy v{policy['policy_version']}, single canonical source, DOMAIN-SET slim) completed successfully.")


if __name__ == "__main__":
    main()
