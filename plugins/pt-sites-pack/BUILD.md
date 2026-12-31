# Build & Verification

This plugin is a pure declarative data pack (`runtime.kind = "declarative-pack"`), so no binary compilation is required.

## Validate Bundled Pack & Redline Gate

```shell
uv sync
uv run landrive-pt-sites validate --pack-dir plugins/pt-sites-pack/pack
uv run landrive-pt-sites check-redlines --repo-root . --check-git-commits
uv run pytest
```

## Refresh from Open-Source Upstream (`Jackett/Jackett` + Local Overrides)

```shell
uv run landrive-pt-sites sync-upstream \
  --profile all \
  --output-dir plugins/pt-sites-pack/pack
```
