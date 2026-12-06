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
  - bili-pcdn.mrs          (Compiled binary ruleset if --mihomo binary is provided)
"""
from __future__ import annotations

import argparse
import datetime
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


def load_extras(root: Path) -> tuple[list[str], list[str], list[str]]:
    extra_path = root / "extra-rules.json"
    data = json.loads(extra_path.read_text(encoding="utf-8"))
    suffix = [d.strip().lower() for d in data.get("suffix_domains", []) if d.strip()]
    exact = [d.strip().lower() for d in data.get("exact_domains", []) if d.strip()]
    adg_extra = [r.strip() for r in data.get("adguard_extra_rules", []) if r.strip()]
    return suffix, exact, adg_extra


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
        ):
            old_checked = old.get("updatedOn")
    updated_on = old_checked or datetime.datetime.now(datetime.timezone.utc).date().isoformat()

    # 1. AdGuard Home DNS filter subscription
    adg_lines = [
        "! Title: Bilibili PCDN & P2P Auto-Sync Filter (Zero-False-Positive)",
        f"! Description: Auto-synced from SukkaW upstream + curated Bilibili P2P/PCDN rules ({len(all_suffix)} suffix + {len(all_exact)} exact + {len(adg_extra)} regex).",
        f"! Homepage: https://github.com/JunerLee/bili-pcdn-rules",
        f"! Upstream: {UPSTREAM_REPO}",
        f"! Updated: {updated_on}",
        "! Expires: 12 hours",
        "!",
        "! --- Upstream & Curated Root/Suffix Domains ---",
        *[f"||{d}^" for d in all_suffix],
        "!",
        "! --- Exact Bilibili PCDN / HTTPDNS / STUN Hosts ---",
        *[f"||{d}^" for d in all_exact],
        "!",
        "! --- Pattern / Regex Guards ---",
        *adg_extra,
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

    # 5. Normalized JSON metadata
    snapshot = {
        "upstream": UPSTREAM_URL,
        "updatedOn": updated_on,
        "count": len(mihomo_entries),
        "upstream_suffix": upstream_suffix,
        "upstream_exact": upstream_exact,
        "upstream_keywords": upstream_keywords,
        "suffix_domains": all_suffix,
        "exact_domains": all_exact,
        "adguard_extra_rules": adg_extra,
    }
    json_path.write_text(json.dumps(snapshot, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    # 6. Binary MRS ruleset (compiled & round-trip verified via Mihomo)
    if mihomo:
        mrs_path = root / "bili-pcdn.mrs"
        subprocess.run(
            [mihomo, "convert-ruleset", "domain", "text", str(list_path), str(mrs_path)],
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
        print(f"Compiled & verified {mrs_path.name} ({mrs_path.stat().st_size} bytes, {len(decoded)} entries)")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--mihomo", default=None, help="Path to mihomo binary to build bili-pcdn.mrs")
    args = parser.parse_args()

    up_suffix, up_exact, up_kw = fetch_upstream()
    ex_suffix, ex_exact, adg_extra = load_extras(args.root)
    write_outputs(args.root, up_suffix, up_exact, up_kw, ex_suffix, ex_exact, adg_extra, args.mihomo)
    print(
        f"Synced Bilibili PCDN rules: upstream=({len(up_suffix)} suffix, {len(up_exact)} exact, {len(up_kw)} kw), "
        f"extras=({len(ex_suffix)} suffix, {len(ex_exact)} exact, {len(adg_extra)} regex)"
    )


if __name__ == "__main__":
    main()
