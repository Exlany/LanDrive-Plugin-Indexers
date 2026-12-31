English | [简体中文](README.zh-CN.md)

# LanDrive Plugin Indexers (`Exlany/LanDrive-Plugin-Indexers`)

Indexer plugins for **LanDrive** (Plugin Manifest v1) supporting multi-site search and automated subscription tracking. Install only what you need from two plugin types:

1. **General Site Rule Pack — PT Sites Declarative Pack (`org.exlany.pt-sites-pack`)**
   Pure rule catalog covering 500+ global and Chinese trackers via open-source HTTPS site definitions, plus an encrypted extension pack unlocked inside LanDrive. Contains **no executable code** — recommended for most standard trackers.
2. **Specialized API Adapters** (split into two lightweight native packages with zero external runtime dependencies; install either or both as needed for 15 trackers with custom APIs or page layouts):
   - **Core Pack (`org.exlany.pt-api-adapters`, 8 sites)**:
     - M-Team v2: `mteam`
     - TNode: `zhuque`
     - NexusPHP JSON & custom REST APIs: `hddolby`, `rousipro`, `piggo`, `sunnypt`, `yemapt`, `hxpt` (FluxTorrent)
   - **Extended Pack (`org.exlany.pt-api-adapters-ext`, 7 sites)**:
     - Specialized HTML & grouped parsers: `hdarea`, `colapt`, `haidan`, `hdwing`
     - Session, API-key & custom REST sites: `torrentleech`, `milkie`, `stageabove`

> [!IMPORTANT]
> **Privacy & Security**: No accounts, cookies, API keys, passkeys, or tokens are embedded anywhere in this repository. Your credentials stay strictly in **LanDrive's encrypted local credential vault**, are loaded on demand only when querying the matching site, and are sent exclusively over HTTPS to allowlisted public domains.

## Quick Start

> Private trackers require your own active accounts. This repository provides no accounts or invites, connects only over HTTPS to allowlisted public sites with built-in per-site rate limiting, and works alongside a downloader connected to LanDrive.

1. **Add repository & install**: Open **Plugin Manager / Plugin Sources** in LanDrive, add this repository URL, then install and enable **PT Sites Declarative Pack** and/or the **PT Specialized API Adapters** packs you need:
   ```text
   https://github.com/Exlany/LanDrive-Plugin-Indexers
   ```
2. **Select your sites**: Enable only the trackers you actively use, and optionally adjust the per-site request interval and **Prefer freeleech** setting.
3. **Enter local credentials**: Paste your browser `Cookie`, `API Key`, `Token`, or `Passkey` into each enabled site's encrypted prompt in LanDrive. Credentials are stored locally in LanDrive's encrypted vault and cleared from memory after each request.

> [!WARNING]
> Never include cookies, API keys, passkeys, or private RSS URLs in GitHub issues or screenshots.

## Rule Sources & Weekly Updates

- **General site rule pack**: Built from open-source HTTPS site definitions combined with public [site overrides](overrides/site-overrides.yml), while extended private-segment rules are delivered as an encrypted pack unlocked in LanDrive. All rules pass an [offline audit](docs/developer.md#rule-audit) checking domains, syntax, and safety constraints.
- **Specialized API adapters**: Standalone Rust plugins with built-in HTTPS transport, strict per-site domain allowlists, and automatic rate-limit backoff — no Python or third-party runtime required.
- **Weekly automatic sync**: Every Monday, [`.github/workflows/weekly-sync.yml`](.github/workflows/weekly-sync.yml) refreshes upstream public rule definitions, applies `overrides/site-overrides.yml` with zero duplicate site IDs, runs automated safety checks, and opens an update PR.
- **Non-destructive updates**: Clicking **Check for Updates** in LanDrive refreshes rules or adapters without clearing your saved credentials or enabled sites.

## Prebuilt Packages

The [release workflow](.github/workflows/package-native-plugin.yml) builds ready-to-use packages for both specialized API adapter plugins on Linux (x86-64 / ARM64), macOS (ARM64), and Windows (x64). See the [verification instructions](docs/developer.md#native-release) for package contents and SHA-256 checksums.

## FAQ

- **Which plugins should I enable?**
  Start with **PT Sites Declarative Pack** for 500+ standard trackers (rule-only, no executable code). If you use any of the 15 trackers listed above, also install the matching **Core** and/or **Extended** pack of **PT Specialized API Adapters**.
- **Why is search slow or returning empty results?**
  Enable only sites where you hold an active account. If a configured site returns nothing, check whether your cookie/token expired, rate limits or browser checks were triggered (visit the site in a browser and increase the request interval), or the domain changed (check for plugin updates in LanDrive).
- **A site changed its domain or stopped working — what should I do?**
  Open an issue with the **site name** and its **new public domain** (never attach personal credentials).

## Rights & Takedown Notice

If you believe any content in this repository infringes your rights, please open an issue or contact the maintainers for prompt removal.

---

<details>
<summary>Developer &amp; Maintainer Documentation</summary>

See [docs/developer.md](docs/developer.md) for repository layout, native plugin architecture and builds, encrypted private-rules pack tooling, upstream sync, rule conversion, static redline checks, and test commands.

</details>
