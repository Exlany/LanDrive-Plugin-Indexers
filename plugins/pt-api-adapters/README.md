# PT Specialized API Adapters — Core JSON/API (`org.exlany.pt-api-adapters`)

Clean-room pure Rust `managed-native-process` plugin (`stdio-framed-jsonrpc-v1`) providing `media.subscription-backend@1` across the 8 core JSON and Token API private trackers for **LanDrive** (`LanDrive Plugin Manifest v1`, zero Python runtime dependency, strictly within the host `<= 8` `egress_allowlist` ceiling).

- **Runtime**: `managed-native-process` (`stdio-framed-jsonrpc-v1`), zero `unsafe` code, sandbox-native `rustls` + `webpki-roots` HTTPS/1.1 transport.
- **Included Site Adapters (8 sites / 8 egress domains)**:
  - **M-Team v2 Token-JSON API**: `mteam`
  - **TNode JSON API**: `zhuque`
  - **NexusPHP-JSON / Custom REST APIs**: `hddolby`, `rousipro`, `piggo`, `sunnypt`, `yemapt`, `hxpt` (FluxTorrent)
- **Declarative Site Config**: Volatile per-site parameters (base URLs, alternate domains, API endpoint paths, credential slot names, non-secret static headers, category/sort maps, and rate-limit defaults) live in [`sites.v1.json`](sites.v1.json) validated against [`schemas/sites.v1.schema.json`](schemas/sites.v1.schema.json). The Rust binary embeds `sites.v1.json` at compile time and supports an optional validated runtime override via `LANDRIVE_PT_SITES_PATH`.
- **Extended Companion Package**: See `plugins/pt-api-adapters-ext` (`org.exlany.pt-api-adapters-ext`) for the remaining 7 specialized HTML, session, and API trackers (`colapt`, `haidan`, `hdarea`, `hdwing`, `milkie`, `stageabove`, `torrentleech`).
- **Security**: Zero embedded Cookies, API Keys, Passkeys, or Tokens. Per-site credentials are retrieved strictly on demand from host-encrypted `sealed_state` slots (`pt.<site_id>.credentials`), redacted in diagnostics, and zeroized on drop. Outbound traffic is locked to HTTPS (port 443), a static public-domain egress allowlist, and a public-IP SSRF guard with per-site pacing and `429` / `Retry-After` backoff.
