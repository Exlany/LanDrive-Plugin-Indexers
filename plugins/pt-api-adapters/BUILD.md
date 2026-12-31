# Build & Verification

This plugin is a pure Rust `managed-native-process` binary (`crates/pt-api-adapters`) with zero Python runtime dependency.

## Build, Stamp & Verify Locally

```shell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --locked --release -p landrive-plugin-pt-api-adapters
```

To synchronize `egress_allowlist` and schema site enums from `plugins/pt-api-adapters/sites.v1.json` and stamp/verify release binary SHA-256 digests and byte lengths into both native manifests:

```shell
uv run --locked python scripts/sync_native_adapters.py \
  --target windows:x86_64:target/release/landrive-plugin-pt-api-adapters.exe \
  --sync --check
```

To verify zero manifest/schema drift against `sites.v1.json` without modifying files (also enforced in CI):

```shell
uv run --locked python scripts/sync_native_adapters.py --check
```

The [release workflow](https://github.com/Exlany/LanDrive-Plugin-Indexers/blob/main/.github/workflows/package-native-plugin.yml) verifies Linux x86-64 and ARM64, macOS ARM64 and Windows x64 builds. Follow the [release guide](https://github.com/Exlany/LanDrive-Plugin-Indexers/blob/main/docs/developer.md#native-release) to verify the ZIPs or stamp copies of both manifests locally.

## Stateless Self-Check

```shell
cargo run -p landrive-plugin-pt-api-adapters -- --health
cargo run -p landrive-plugin-pt-api-adapters -- --cli list-adapters
```

Credentials are never accepted via CLI flags or disk files; live queries run exclusively through LanDrive's `stdio-framed-jsonrpc-v1` host transport with encrypted `sealed_state` callbacks.
