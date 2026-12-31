# PT Specialized API Adapters — Extended (`org.exlany.pt-api-adapters-ext`)

Companion clean-room pure Rust `managed-native-process` plugin (`stdio-framed-jsonrpc-v1`) providing `media.subscription-backend@1` across the 7 extended specialized HTML, session, and API private tracker adapters for **LanDrive** (`LanDrive Plugin Manifest v1`, strictly within the host `<= 8` `egress_allowlist` ceiling).

- **Runtime**: `managed-native-process` (`stdio-framed-jsonrpc-v1`), shared binary crate (`crates/pt-api-adapters`), zero `unsafe` code, sandbox-native `rustls` + `webpki-roots` HTTPS/1.1 transport.
- **Included Site Adapters (7 sites / 7 egress domains)**:
  - **Specialized NexusPHP HTML / Grouped Parsers**: `colapt`, `haidan`, `hdarea`, `hdwing`
  - **Session / API-Key / Custom JSON Trackers**: `milkie`, `stageabove`, `torrentleech`
- **Declarative Site Config**: Shares [`../pt-api-adapters/sites.v1.json`](https://github.com/Exlany/LanDrive-Plugin-Indexers/blob/main/plugins/pt-api-adapters/sites.v1.json) as the single source of truth for per-site volatile parameters (domains, API paths, auth slots, static headers, category/sort maps, and rate-limit defaults), with `egress_allowlist` and schema site enums derived deterministically via `scripts/sync_native_adapters.py`.
- **Core Companion Package**: See `plugins/pt-api-adapters` (`org.exlany.pt-api-adapters`) for the 8 core JSON/Token API trackers (`mteam`, `zhuque`, `hddolby`, `rousipro`, `piggo`, `sunnypt`, `yemapt`, `hxpt`).
- **Security**: Zero embedded credentials. Per-site credentials are read strictly on demand from host-encrypted `sealed_state` slots (`pt.<site_id>.credentials`), redacted in diagnostics, and zeroized on drop.
