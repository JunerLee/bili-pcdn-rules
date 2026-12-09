#!/usr/bin/env python3
"""Sync Bilibili PCDN / P2P blocklists from SukkaW upstream + curated local extras.

Upstream source (MIT):
  https://github.com/SukkaW/Make-Bilibili-Great-Than-Ever-Before
  File: src/core/player/cdn-classify.ts

Outputs:
  - adguard-bili-pcdn.txt  (AdGuard Home DNS filter subscription)
  - bili-pcdn.list         (Mihomo/Clash format: text, behavior: domain)
  - bili-pcdn.yaml         (Mihomo/Clash/Stash format: yaml, behavior: domain)
  - bili-pcdn-loon.list    (Loon [Remote Rule] DOMAIN/DOMAIN-SUFFIX without policy)
  - bili-pcdn.json         (Normalized audit snapshot metadata)
  - bili-pcdn.mrs          (Compiled binary domain ruleset if --mihomo binary is provided)
  - bili-pcdn-ips.txt      (Plain IPv4/IPv6 list for OpenWrt nftables auto-sync)
  - bili-pcdn-ip.list      (Mihomo/Clash format: text, behavior: ipcidr)
  - bili-pcdn-ip-loon.list (Loon [Remote Rule] IP-CIDR/IP-CIDR6 without policy)
  - bili-pcdn-ip.mrs       (Compiled binary ipcidr ruleset if --mihomo binary is provided)
"""
from __future__ import annotations

import argparse
import concurrent.futures
import datetime
import ipaddress
import json
import re
import subprocess
import tempfile
import urllib.request
from pathlib import Path

UPSTREAM_URL = (
    "https://raw.githubusercontent.com/SukkaW/"
    "Make-Bilibili-Great-Than-Ever-Before/master/src/core/player/cdn-classify.ts"
)
UPSTREAM_REPO = "https://github.com/SukkaW/Make-Bilibili-Great-Than-Ever-Before"

MIN_UPSTREAM_ITEMS = 6
MAX_TOTAL_DOMAINS = 250
MIN_CONTROL_IPS = 20
MAX_CONTROL_IPS = 250

# Representative China ISP subnets (CT / CU / CM across major provinces) for AliDNS DoH ECS
# so GitHub Actions (running outside China) captures all regional Bilibili HTTPDNS / P2P edge VIPs.
CHINA_ECS_SUBNETS = (
    "116.228.0.0/16", "112.64.0.0/16", "120.204.0.0/16",  # Shanghai CT/CU/CM
    "114.240.0.0/16", "123.112.0.0/16", "111.192.0.0/16", # Beijing
    "113.108.0.0/16", "112.90.0.0/16", "120.196.0.0/16",  # Guangdong
    "115.200.0.0/16", "112.80.0.0/16", "111.1.0.0/16",    # Zhejiang/Jiangsu
    "118.112.0.0/16", "119.4.0.0/16", "117.136.0.0/16",   # Sichuan
    "59.172.0.0/16", "221.232.0.0/16", "111.172.0.0/16",  # Hubei
    "218.2.0.0/16", "61.135.0.0/16", "223.104.0.0/16",    # Extra regional
)

# Legitimate Bilibili API & UPOS mirrors whose resolved IPs MUST NEVER enter bili-pcdn-ip.*
# (for instance, api.solseed.cn shares a.w.bilicdn1.com IPs with api.bilibili.com).
PROTECTED_IP_DOMAINS = (
    "a.w.bilicdn1.com",
    "api.bilibili.com",
    "www.bilibili.com",
    "grpc.biliapi.net",
    "i0.hdslb.com",
    "upos-sz-mirrorcos.bilivideo.com",
    "upos-sz-mirrorhw.bilivideo.com",
    "upos-sz-mirrorali.bilivideo.com",
    "upos-sz-mirrorbd.bilivideo.com",
    "upos-sz-estgcos.bilivideo.com",
    "upos-sz-estgoss.bilivideo.com",
    "www.taobao.com",
    "www.alipay.com",
    "www.dingtalk.com",
    "gw.api.taobao.com",
)

# Upstream domains intentionally excluded from DNS/proxy blocking:
# - yirujs.com: live-captured as the mandatory HTTP 302 landing target of Bilibili's
#   official Huawei Cloud mirrors (upos-sz-mirrorhw / upos-sz-mirrorhwo1 -> zz12/zz13.yirujs.com
#   on China Mobile enterprise CDN cdn.chinamobile.com). Browser userscripts rewrite it to mirrorcos,
#   whereas DNS/proxy blocking breaks official mirrorhw/mirrorhwo1 fallback and causes videos to stall!
EXCLUDE_UPSTREAM_DOMAINS = frozenset({
    "yirujs.com",
})

# Hard safety guardrail: NEVER allow upstream parser drift or mistakes to block
# official Bilibili APIs/UPOS mirrors or mainstream public cloud CDNs.
PROTECTED_HOSTS = frozenset({
    "yirujs.com",
    "zz12.yirujs.com",
    "zz13.yirujs.com",
    "bilibili.com",
    "api.bilibili.com",
    "app.bilibili.com",
    "www.bilibili.com",
    "grpc.biliapi.net",
    "hdslb.com",
    "i0.hdslb.com",
    "i1.hdslb.com",
    "i2.hdslb.com",
    "s1.hdslb.com",
    "bilivideo.com",
    "bilivideo.cn",
    "bilivideo.net",
    "upos-sz-mirrorcos.bilivideo.com",
    "upos-sz-mirrorcosb.bilivideo.com",
    "upos-sz-mirrorcoso1.bilivideo.com",
    "upos-sz-mirrorbd.bilivideo.com",
    "upos-sz-mirrorali.bilivideo.com",
    "upos-sz-mirrorhw.bilivideo.com",
    "upos-sz-mirrorhwo1.bilivideo.com",
    "upos-sz-estgcos.bilivideo.com",
    "upos-sz-estgoss.bilivideo.com",
    "cn-lnsy-cu-01-03.bilivideo.com",
    "akamaized.net",
    "jomodns.com",
    "cdnhwc2.com",
    "ksyuncdn.com",
    "ksyungslb.com",
    "bsccdn.com",
    "douyincdn.com",
    "douyinliving.com",
    "qq.com",
    "weixin.qq.com",
    "apple.com",
    "github.com",
})

DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$")


def fetch_upstream() -> tuple[list[str], list[str], list[str]]:
    """Fetch and parse knownP2pCdnDomainPattern from SukkaW cdn-classify.ts."""
    req = urllib.request.Request(
        UPSTREAM_URL,
        headers={"User-Agent": "bili-pcdn-rules-sync/1.0"},
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        ts_src = resp.read().decode("utf-8")

    m = re.search(
        r"const\s+knownP2pCdnDomainPattern\s*=\s*createRetrieKeywordFilter\(\s*\[(.*?)\]\s*\)",
        ts_src,
        re.DOTALL,
    )
    if not m:
        raise SystemExit("Safety abort: could not locate knownP2pCdnDomainPattern in upstream cdn-classify.ts")

    array_body = m.group(1)
    # Strip line comments (// ...) and block comments (/* ... */) before reading quoted strings.
    array_body = re.sub(r"/\*.*?\*/", "", array_body, flags=re.DOTALL)
    array_body = re.sub(r"//[^\n]*", "", array_body)
    raw_items = [tok.strip().lower() for tok in re.findall(r"['\"]([^'\"]+)['\"]", array_body)]

    if len(raw_items) < MIN_UPSTREAM_ITEMS:
        raise SystemExit(
            f"Safety abort: expected >= {MIN_UPSTREAM_ITEMS} upstream entries, got {len(raw_items)}: {raw_items}"
        )

    suffix_domains: set[str] = set()
    exact_domains: set[str] = set()
    keywords: set[str] = set()

    for item in raw_items:
        if item in (".mcdn.bilivideo", "mcdn.bilivideo"):
            suffix_domains.update({"mcdn.bilivideo.cn", "mcdn.bilivideo.com", "mcdn.bilivideo.net"})
            continue

        cleaned = item.lstrip(".")
        if cleaned in EXCLUDE_UPSTREAM_DOMAINS:
            continue
        if DOMAIN_RE.match(cleaned):
            # Specific UPOS hosts (like upos-sz-mirror14b.bilivideo.com) are exact hosts;
            # vendor domains (szbdyd.com, yirujs.com, mountaintoys.cn, etc.) are suffix rules.
            if cleaned.startswith("upos-") and cleaned.endswith(".bilivideo.com"):
                exact_domains.add(cleaned)
            else:
                suffix_domains.add(cleaned)
        elif re.match(r"^[a-z0-9-]+$", cleaned):
            keywords.add(cleaned)
            if cleaned.startswith("302"):
                exact_domains.add(f"upos-sz-{cleaned}.bilivideo.com")
        else:
            raise SystemExit(f"Safety abort: unrecognized upstream token format: {item!r}")

    return sorted(suffix_domains), sorted(exact_domains), sorted(keywords)


def load_extras(root: Path) -> tuple[list[str], list[str], list[str], list[str], list[str], list[str]]:
    extra_path = root / "extra-rules.json"
    data = json.loads(extra_path.read_text(encoding="utf-8"))
    suffix = [d.strip().lower() for d in data.get("suffix_domains", []) if d.strip()]
    exact = [d.strip().lower() for d in data.get("exact_domains", []) if d.strip()]
    adg_extra = [r.strip() for r in data.get("adguard_extra_rules", []) if r.strip()]
    ip_sync_domains = [d.strip().lower() for d in data.get("ip_sync_domains", []) if d.strip()]
    extra_ips = data.get("extra_ips", {}) or {}
    extra_v4 = [ip.strip() for ip in extra_ips.get("ipv4", []) if ip.strip()]
    extra_v6 = [ip.strip() for ip in extra_ips.get("ipv6", []) if ip.strip()]
    return suffix, exact, adg_extra, ip_sync_domains, extra_v4, extra_v6


def _doh_query_one(domain: str, ecs: str, rtype: str) -> tuple[str, str, list[str]]:
    url = f"https://dns.alidns.com/resolve?name={domain}&type={rtype}&edns_client_subnet={ecs}"
    req = urllib.request.Request(url, headers={"User-Agent": "bili-pcdn-rules-sync/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        out = []
        for ans in payload.get("Answer") or []:
            if (rtype == "A" and ans.get("type") == 1) or (rtype == "AAAA" and ans.get("type") == 28):
                raw = (ans.get("data") or "").strip()
                try:
                    ip_obj = ipaddress.ip_address(raw)
                except ValueError:
                    continue
                if ip_obj.is_global:
                    out.append(ip_obj.compressed)
        return domain, rtype, out
    except Exception:
        return domain, rtype, []


def sync_control_plane_ips(
    ip_sync_domains: list[str],
    extra_v4: list[str],
    extra_v6: list[str],
) -> tuple[list[str], list[str], dict[str, list[str]]]:
    """Resolve dedicated Bilibili HTTPDNS / solseed edge / STUN control-plane IPs nationwide."""
    by_domain: dict[str, set[str]] = {d: set() for d in ip_sync_domains}
    protected_ips: set[str] = set()

    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as pool:
        futs = [
            pool.submit(_doh_query_one, d, ecs, rt)
            for d in ip_sync_domains
            for ecs in CHINA_ECS_SUBNETS
            for rt in ("A", "AAAA")
        ]
        # Sample 6 representative ECS subnets for protected legitimate hosts.
        pfuts = [
            pool.submit(_doh_query_one, d, ecs, rt)
            for d in PROTECTED_IP_DOMAINS
            for ecs in CHINA_ECS_SUBNETS[:6]
            for rt in ("A", "AAAA")
        ]
        for fut in concurrent.futures.as_completed(futs):
            d, _rt, ips = fut.result()
            by_domain[d].update(ips)
        for fut in concurrent.futures.as_completed(pfuts):
            _d, _rt, ips = fut.result()
            protected_ips.update(ips)

    v4_set: set[ipaddress.IPv4Address] = set()
    v6_set: set[ipaddress.IPv6Address] = set()
    domain_map: dict[str, list[str]] = {}

    for d, ips in sorted(by_domain.items()):
        safe = sorted(ip for ip in ips if ip not in protected_ips)
        if safe:
            domain_map[d] = safe
        for ip_s in safe:
            obj = ipaddress.ip_address(ip_s)
            if isinstance(obj, ipaddress.IPv4Address):
                v4_set.add(obj)
            else:
                v6_set.add(obj)

    for ip_s in extra_v4:
        obj = ipaddress.ip_address(ip_s)
        if isinstance(obj, ipaddress.IPv4Address) and obj.is_global and obj.compressed not in protected_ips:
            v4_set.add(obj)
    for ip_s in extra_v6:
        obj = ipaddress.ip_address(ip_s)
        if isinstance(obj, ipaddress.IPv6Address) and obj.is_global and obj.compressed not in protected_ips:
            v6_set.add(obj)

    # Also poll Bilibili's Alibaba Cloud HTTPDNS server-schedule (/191607/ss) for dynamic resolver IPs.
    ali_ss_ips: set[str] = set()
    for ss_url in (
        "http://203.107.1.1/191607/ss",
        "http://203.107.1.1/191607/ss?platform=ios",
    ):
        try:
            req = urllib.request.Request(ss_url, headers={"User-Agent": "bili-pcdn-rules-sync/1.0"})
            with urllib.request.urlopen(req, timeout=5) as resp:
                ss_data = json.loads(resp.read().decode("utf-8"))
            for raw_ip in (ss_data.get("service_ip") or []) + (ss_data.get("service_ipv6") or []):
                try:
                    obj = ipaddress.ip_address(raw_ip.strip())
                except ValueError:
                    continue
                if obj.is_global and obj.compressed not in protected_ips:
                    ali_ss_ips.add(obj.compressed)
                    if isinstance(obj, ipaddress.IPv4Address):
                        v4_set.add(obj)
                    else:
                        v6_set.add(obj)
        except Exception:
            pass
    if ali_ss_ips:
        domain_map["aliyun-httpdns-191607-ss"] = sorted(ali_ss_ips)

    v4_sorted = [str(ip) for ip in sorted(v4_set)]
    v6_sorted = [str(ip) for ip in sorted(v6_set)]
    total_ips = len(v4_sorted) + len(v6_sorted)
    if total_ips < MIN_CONTROL_IPS or total_ips > MAX_CONTROL_IPS:
        raise SystemExit(
            f"Safety abort: unexpected control-plane IP count ({total_ips}; v4={len(v4_sorted)}, v6={len(v6_sorted)})"
        )
    return v4_sorted, v6_sorted, domain_map


def validate_rules(suffix_domains: list[str], exact_domains: list[str]) -> None:
    total = len(suffix_domains) + len(exact_domains)
    if total < MIN_UPSTREAM_ITEMS or total > MAX_TOTAL_DOMAINS:
        raise SystemExit(f"Safety abort: unexpected total domain count ({total})")

    for d in suffix_domains:
        if not DOMAIN_RE.match(d):
            raise SystemExit(f"Safety abort: invalid suffix domain {d!r}")
        for protected in PROTECTED_HOSTS:
            if protected == d or protected.endswith("." + d):
                raise SystemExit(f"Safety abort: suffix {d!r} would block protected host {protected!r}")

    for d in exact_domains:
        if not DOMAIN_RE.match(d):
            raise SystemExit(f"Safety abort: invalid exact domain {d!r}")
        if d in PROTECTED_HOSTS:
            raise SystemExit(f"Safety abort: exact domain {d!r} is in PROTECTED_HOSTS")


def write_outputs(
    root: Path,
    upstream_suffix: list[str],
    upstream_exact: list[str],
    upstream_keywords: list[str],
    extra_suffix: list[str],
    extra_exact: list[str],
    adg_extra: list[str],
    ipv4_list: list[str],
    ipv6_list: list[str],
    ip_sources: dict[str, list[str]],
    mihomo: str | None,
) -> None:
    all_suffix = sorted(set(upstream_suffix) | set(extra_suffix))
    # Drop exact domains already covered by a suffix domain.
    all_exact = sorted(
        d
        for d in (set(upstream_exact) | set(extra_exact))
        if d not in all_suffix and not any(d.endswith("." + s) for s in all_suffix)
    )
    validate_rules(all_suffix, all_exact)

    mihomo_entries = [f"+.{d}" for d in all_suffix] + all_exact
    ip_cidrs = [f"{ip}/32" for ip in ipv4_list] + [f"{ip}/128" for ip in ipv6_list]

    # Keep snapshot date deterministic unless content actually changed.
    json_path = root / "bili-pcdn.json"
    old_checked = None
    if json_path.exists():
        old = json.loads(json_path.read_text(encoding="utf-8"))
        if (
            old.get("suffix_domains") == all_suffix
            and old.get("exact_domains") == all_exact
            and old.get("adguard_extra_rules") == adg_extra
            and old.get("upstream_keywords") == upstream_keywords
            and old.get("ipv4") == ipv4_list
            and old.get("ipv6") == ipv6_list
        ):
            old_checked = old.get("updatedOn")
    updated_on = old_checked or datetime.datetime.now(datetime.timezone.utc).date().isoformat()

    # 1. AdGuard Home DNS filter subscription
    # Use $dnsrewrite=NXDOMAIN instead of default 0.0.0.0/:: so iOS/ijkplayer/QUIC
    # fails immediately at getaddrinfo() (EAI_NONAME in 0.2ms) instead of attempting
    # loopback TCP/QUIC connects to :: / 0.0.0.0 and stalling 3-8s before UPOS fallback.
    adg_lines = [
        "! Title: Bilibili PCDN & P2P Auto-Sync Filter (Zero-False-Positive, Fast NXDOMAIN)",
        f"! Description: Auto-synced from SukkaW upstream + curated Bilibili P2P/PCDN rules ({len(all_suffix)} suffix + {len(all_exact)} exact + {len(adg_extra)} regex) using fast NXDOMAIN rewrites.",
        f"! Homepage: https://github.com/JunerLee/bili-pcdn-rules",
        f"! Upstream: {UPSTREAM_REPO}",
        f"! Updated: {updated_on}",
        "! Expires: 12 hours",
        "!",
        "! --- Upstream & Curated Root/Suffix Domains ---",
        *[f"||{d}^$dnsrewrite=NXDOMAIN" for d in all_suffix],
        "!",
        "! --- Exact Bilibili PCDN / HTTPDNS / STUN Hosts ---",
        *[f"||{d}^$dnsrewrite=NXDOMAIN" for d in all_exact],
        "!",
        "! --- Pattern / Regex Guards ---",
        *[r if "$dnsrewrite=" in r else f"{r}$dnsrewrite=NXDOMAIN" for r in adg_extra],
    ]
    (root / "adguard-bili-pcdn.txt").write_text("\n".join(adg_lines) + "\n", encoding="utf-8")

    header_lines = [
        f"# Upstream: {UPSTREAM_URL}",
        f"# Updated: {updated_on}",
        f"# Count: {len(mihomo_entries)} ({len(all_suffix)} suffix, {len(all_exact)} exact)",
    ]

    # 2. Mihomo plain text (format: text, behavior: domain)
    list_path = root / "bili-pcdn.list"
    list_path.write_text("\n".join([*header_lines, *mihomo_entries]) + "\n", encoding="utf-8")

    # 3. Mihomo / Stash YAML (format: yaml, behavior: domain)
    yaml_lines = [*header_lines, "payload:", *[f"  - '{entry}'" for entry in mihomo_entries]]
    (root / "bili-pcdn.yaml").write_text("\n".join(yaml_lines) + "\n", encoding="utf-8")

    # 4. Loon [Remote Rule] (no policy column; bound via policy=REJECT in Loon config)
    loon_lines = [
        *header_lines,
        *[f"DOMAIN-SUFFIX,{d}" for d in all_suffix],
        *[f"DOMAIN,{d}" for d in all_exact],
    ]
    (root / "bili-pcdn-loon.list").write_text("\n".join(loon_lines) + "\n", encoding="utf-8")

    # 5. Control-plane IP outputs (HTTPDNS + solseed P2P edge + Bilibili STUN)
    ip_header = [
        "# Bilibili HTTPDNS / P2P Signaling (solseed) / STUN Control-Plane IPs",
        f"# Updated: {updated_on}",
        f"# Count: {len(ip_cidrs)} ({len(ipv4_list)} IPv4, {len(ipv6_list)} IPv6)",
    ]
    (root / "bili-pcdn-ips.txt").write_text(
        "\n".join([*ip_header, *ipv4_list, *ipv6_list]) + "\n", encoding="utf-8"
    )
    ip_list_path = root / "bili-pcdn-ip.list"
    ip_list_path.write_text("\n".join([*ip_header, *ip_cidrs]) + "\n", encoding="utf-8")
    ip_loon_lines = [
        *ip_header,
        *[f"IP-CIDR,{ip}/32,no-resolve" for ip in ipv4_list],
        *[f"IP-CIDR6,{ip}/128,no-resolve" for ip in ipv6_list],
    ]
    (root / "bili-pcdn-ip-loon.list").write_text("\n".join(ip_loon_lines) + "\n", encoding="utf-8")

    # 6. Normalized JSON metadata
    snapshot = {
        "upstream": UPSTREAM_URL,
        "updatedOn": updated_on,
        "count": len(mihomo_entries),
        "ip_count": len(ip_cidrs),
        "upstream_suffix": upstream_suffix,
        "upstream_exact": upstream_exact,
        "upstream_keywords": upstream_keywords,
        "suffix_domains": all_suffix,
        "exact_domains": all_exact,
        "adguard_extra_rules": adg_extra,
        "ipv4": ipv4_list,
        "ipv6": ipv6_list,
        "ip_sources": ip_sources,
    }
    json_path.write_text(json.dumps(snapshot, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    # 7. Binary MRS rulesets (domain + ipcidr, compiled & round-trip verified via Mihomo)
    if mihomo:
        mrs_path = root / "bili-pcdn.mrs"
        subprocess.run(
            [mihomo, "convert-ruleset", "domain", "text", str(list_path), str(mrs_path)],
            check=True,
        )
        ip_mrs_path = root / "bili-pcdn-ip.mrs"
        subprocess.run(
            [mihomo, "convert-ruleset", "ipcidr", "text", str(ip_list_path), str(ip_mrs_path)],
            check=True,
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            verify_txt = Path(tmpdir) / "verify.txt"
            subprocess.run(
                [mihomo, "convert-ruleset", "domain", "mrs", str(mrs_path), str(verify_txt)],
                check=True,
            )
            decoded = [
                line.strip()
                for line in verify_txt.read_text(encoding="utf-8").splitlines()
                if line.strip() and not line.startswith("#")
            ]
            if set(decoded) != set(mihomo_entries):
                raise SystemExit(
                    f"MRS round-trip verification failed: expected {len(mihomo_entries)}, got {len(decoded)}"
                )
            verify_ip_txt = Path(tmpdir) / "verify-ip.txt"
            subprocess.run(
                [mihomo, "convert-ruleset", "ipcidr", "mrs", str(ip_mrs_path), str(verify_ip_txt)],
                check=True,
            )
            decoded_ip = [
                line.strip()
                for line in verify_ip_txt.read_text(encoding="utf-8").splitlines()
                if line.strip() and not line.startswith("#")
            ]
            # Compare normalized networks (Mihomo may collapse adjacent /32s if any exist).
            expected_nets = {ipaddress.ip_network(x) for x in ip_cidrs}
            actual_nets = {ipaddress.ip_network(x) for x in decoded_ip}
            expanded_actual = set()
            for net in actual_nets:
                if net.num_addresses <= 4:
                    expanded_actual.update(ipaddress.ip_network(f"{h}/{net.max_prefixlen}") for h in net)
                else:
                    expanded_actual.add(net)
            if expanded_actual != expected_nets:
                raise SystemExit(
                    f"IP MRS round-trip verification failed: expected {len(expected_nets)}, got {len(expanded_actual)}"
                )
        print(f"Compiled & verified {mrs_path.name} ({mrs_path.stat().st_size} bytes, {len(decoded)} entries)")
        print(f"Compiled & verified {ip_mrs_path.name} ({ip_mrs_path.stat().st_size} bytes, {len(decoded_ip)} entries)")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--mihomo", default=None, help="Path to mihomo binary to build bili-pcdn*.mrs")
    args = parser.parse_args()

    up_suffix, up_exact, up_kw = fetch_upstream()
    ex_suffix, ex_exact, adg_extra, ip_sync_domains, extra_v4, extra_v6 = load_extras(args.root)
    ipv4_list, ipv6_list, ip_sources = sync_control_plane_ips(ip_sync_domains, extra_v4, extra_v6)
    write_outputs(
        args.root,
        up_suffix,
        up_exact,
        up_kw,
        ex_suffix,
        ex_exact,
        adg_extra,
        ipv4_list,
        ipv6_list,
        ip_sources,
        args.mihomo,
    )
    print(
        f"Synced Bilibili PCDN rules: upstream=({len(up_suffix)} suffix, {len(up_exact)} exact, {len(up_kw)} kw), "
        f"extras=({len(ex_suffix)} suffix, {len(ex_exact)} exact, {len(adg_extra)} regex), "
        f"control_ips=({len(ipv4_list)} IPv4, {len(ipv6_list)} IPv6)"
    )


if __name__ == "__main__":
    main()
