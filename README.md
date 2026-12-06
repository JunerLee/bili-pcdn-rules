# bili-pcdn-rules

Auto-synced, zero-false-positive Bilibili PCDN & P2P blocklists for **AdGuard Home**, **OpenClash / Clash Mihomo**, **Stash**, and **Loon**.

## Sources & Safety Guardrails

- **Upstream (MIT)**: [SukkaW/Make-Bilibili-Great-Than-Ever-Before](https://github.com/SukkaW/Make-Bilibili-Great-Than-Ever-Before) (`src/core/player/cdn-classify.ts`)
- **Curated Local Additions** (`extra-rules.json`): Live-captured Bilibili P2P gRPC trackers (e.g. `solseed.cn`), `httpdns.bilivideo.com`, `p2p/skynet.bilivideo.com`, commercial PCDN box domains (`xycdn.com`, `onethingpcs.com`, `kuiniuca.com`, `uhabo.com`), and AdGuard regex guards (`/^upos-[a-z0-9-]+-302[a-z0-9-]*\.bilivideo\.com$/`).
- **Anti-False-Positive Guard**: CI aborts if any rule would block official Bilibili APIs/UPOS mirrors (`bilivideo.com`, `upos-sz-mirrorcos/bd/ali/hw`, `hdslb.com`) or mainstream public cloud CDNs (`jomodns.com`, `cdnhwc2.com`, `ksyuncdn.com`, `bsccdn.com`, `douyincdn.com`).
- **Schedule**: Automatically synced twice weekly (Monday & Thursday 12:15 UTC+8) via GitHub Actions; only commits when upstream or `extra-rules.json` changes.

## Subscription URLs

| Client | Format | Raw URL |
| :--- | :--- | :--- |
| **AdGuard Home** | DNS Filter (`\|\|domain^` + regex) | `https://raw.githubusercontent.com/JunerLee/bili-pcdn-rules/main/adguard-bili-pcdn.txt` |
| **OpenClash / Mihomo / Stash** | Binary MRS (`behavior: domain`) | `https://raw.githubusercontent.com/JunerLee/bili-pcdn-rules/main/bili-pcdn.mrs` |
| **Mihomo / Stash (YAML)** | YAML (`behavior: domain`) | `https://raw.githubusercontent.com/JunerLee/bili-pcdn-rules/main/bili-pcdn.yaml` |
| **Loon** | `[Remote Rule]` (`policy=REJECT`) | `https://raw.githubusercontent.com/JunerLee/bili-pcdn-rules/main/bili-pcdn-loon.list` |
