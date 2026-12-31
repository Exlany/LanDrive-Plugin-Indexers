# Build & Verification

This plugin shares the pure Rust `managed-native-process` binary (`crates/pt-api-adapters`) with `plugins/pt-api-adapters` (zero Python runtime dependency).

## Build, Stamp & Verify Locally

```shell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --locked --release -p landrive-plugin-pt-api-adapters
```

To synchronize `egress_allowlist` from `plugins/pt-api-adapters/sites.v1.json` and stamp/verify release binary digests into both manifests:

```shell
uv run --locked python scripts/sync_native_adapters.py \
  --target windows:x86_64:target/release/landrive-plugin-pt-api-adapters.exe \
  --sync --check
```

The [release workflow](https://github.com/Exlany/LanDrive-Plugin-Indexers/blob/main/.github/workflows/package-native-plugin.yml) verifies Linux x86-64 and ARM64, macOS ARM64 and Windows x64 builds. Follow the [release guide](https://github.com/Exlany/LanDrive-Plugin-Indexers/blob/main/docs/developer.md#native-release) to verify the ZIPs or stamp copies of both manifests locally.
