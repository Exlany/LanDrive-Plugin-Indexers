# LanDrive-Plugin-Indexers Agent Guidelines

- This repository (`Exlany/LanDrive-Plugin-Indexers`) is an independent public plugin repository conforming to **LanDrive Plugin Manifest v1**, providing the 500+ site declarative pack (`org.exlany.pt-sites-pack`, `runtime.kind = "declarative-pack"`, `pack_kind = "pt-resource-pack@1"`) and two pure Rust `managed-native-process` API adapter plugins covering 15 specialized trackers (`org.exlany.pt-api-adapters` and `org.exlany.pt-api-adapters-ext`).
- **Hard security & naming rules**:
  - Never commit or hardcode real user Cookies, API Keys, Passkeys, Tokens, or private RSS URLs.
  - Never bypass, crack, or decrypt closed-source authentication binaries or encrypted upstream bundles.
  - Strictly maintain neutral naming (`compat-site-schema` / `external-site-json`) across code, comments, CLI flags, tests, docs, and git commits; run `uv run landrive-pt-sites check-redlines --repo-root . --check-git-commits` before every commit.
  - All generated `site-pack.v1.json` catalogs MUST pass strict `models.validate_manifest()` and `security.scan_output_redlines()` with zero hits.
  - Only use locked `uv` commands (`uv sync`, `uv run pytest`, `uv run landrive-pt-sites ...`).
