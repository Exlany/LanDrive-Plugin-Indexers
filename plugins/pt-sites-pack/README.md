# PT Sites Declarative Pack (`org.exlany.pt-sites-pack`)

Pure declarative `pt-resource-pack@1` plugin providing `media.subscription-backend@1` for LanDrive (`LanDrive Plugin Manifest v1`).

- **Runtime**: `declarative-pack` (`media-rule-engine@1`), zero subprocesses, zero executable code.
- **Upstream**: Open-source Cardigann YAML upstream (`Jackett/Jackett`) with minimal audited local overrides (`overrides/site-overrides.yml`), plus encrypted sealed site rules (`pack/sealed-rules.v1.bin`, 54 sites) unlocked inside LanDrive.
- **Included Pack**: `pack/site-pack.v1.json` + `pack/sealed-rules.v1.bin` + `pack/site-pack.manifest.json` (`all` profile: 621 verified HTTPS global & Chinese PT/BT sites — 567 public rules + 54 encrypted sealed rules, `<= 4 MiB`, `<= 1024` sites).
- **Security**: Zero embedded Cookies, API Keys, Passkeys, or private RSS URLs. All credentials are supplied locally via LanDrive's encrypted prompt and injected by LanDrive only at the final approved egress step.
