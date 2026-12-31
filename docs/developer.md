# Developer and maintainer guide

All three plugins use `manifest_version = 1`. The repository index is `landrive.repository.json`. The public catalog, native site configuration and sealed envelope all use their v1 contracts.

| Plugin | Source of truth | Runtime |
| --- | --- | --- |
| `org.exlany.pt-sites-pack` | `plugins/pt-sites-pack/pack/site-pack.v1.json` | `declarative-pack` (`media-rule-engine@1`, `pt-resource-pack@1`) |
| `org.exlany.pt-api-adapters` | `plugins/pt-api-adapters/sites.v1.json` | `managed-native-process` (shared Rust process, eight core sites) |
| `org.exlany.pt-api-adapters-ext` | The same native catalog, filtered by package ID | `managed-native-process` (shared Rust process, seven extended sites) |

Each `managed-native-process` package permits at most `<= 8` `egress_allowlist` HTTPS destinations on port 443. Its config and input schemas list the site IDs assigned to it. A runtime override cannot expand the compiled network allowlist. The transport checks public addresses before direct connections (SSRF guard) and never follows redirects.

## Local checks

Use Python 3.12 or later and Rust 1.101.0 with rustfmt and Clippy to match the release jobs. Install locked dependencies first. The test suites and the rule audit use local files, generated keys and mock responses. They do not need a tracker account or live tracker access.

```sh
uv sync --locked
uv run --locked pytest -W error
uv run --locked landrive-pt-sites validate --pack-dir plugins/pt-sites-pack/pack --audit-rules
uv run --locked python scripts/sync_native_adapters.py --check
uv run --locked python scripts/check_redlines.py --repo-root . --check-git-commits
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --locked
git diff --check
```

Run the redline check in a full checkout before every commit. Keep private paths, internal references, real credentials, private feed URLs and decrypted rules out of the repository, tests, logs and commit messages.

## Rule audit

`validate` checks the original catalog bytes against `site-pack.manifest.json`, including the digest, schema version, site count, sort order and size limits. JSON keys must be unique. The validator checks regex structure, syntax and capture indices without running expressions against sample input.

`--audit-rules` requires the sibling `landrive.plugin.json`. It checks every listing and feed specification, catches IDs that collide after removing separators, and checks selectors for missing sources, empty alternatives, broken delimiters and dangling combinators. Quoted text, escaped characters, computed titles and optional row-level fields are supported. Static checks cannot tell whether a selector still matches a live page.

The expected `egress_allowlist` is the sorted, duplicate-free union of primary and mirror domains. Every entry uses integer port 443 and purpose `search_and_fetch`. Extra destinations, missing mirrors and unexpected fields fail the exact audit.

- `"rule_audit": "exact"` covers all visible rules. With a key it also covers collisions and destinations across public and sealed rules.
- `"rule_audit": "public-only"` means the manifest refers to nonempty sealed rules and no key was supplied. The audit checks public coverage, entry structure, ordering and the maximum number of possible private destinations. Exact verification of the private portion requires the keyed check below.

## Native build and runtime

`crates/pt-api-adapters/src/main.rs` runs `stdio-framed-jsonrpc-v1` by default. The host sends a four-byte big-endian length followed by JSON. Searches read the requested site's `pt.<site_id>.credentials` slot through `sealed_state` callbacks and zeroize credentials on drop. Never pass account credentials as arguments.

The adapter crate (`crates/pt-api-adapters`) is zero-`unsafe` pure Rust using `rustls` + `webpki-roots` over HTTPS/1.1, with per-site pacing, `429`/`Retry-After` exponential backoff, and normalized `TorrentSearchResult` output. Volatile per-site parameters (base URLs, alternate domains, endpoint paths, auth slot names, static headers, category/sort maps, and rate-limit defaults) live in `plugins/pt-api-adapters/sites.v1.json` and are validated against `plugins/pt-api-adapters/schemas/sites.v1.schema.json`. The following probes run without making a live search.

```sh
cargo build --locked --release -p landrive-plugin-pt-api-adapters
target/release/landrive-plugin-pt-api-adapters --health
target/release/landrive-plugin-pt-api-adapters --cli list-adapters
```

After an intentional change to `sites.v1.json`, run `uv run --locked python scripts/sync_native_adapters.py --sync --check` and review both packages' manifest and schema changes. Use `--check` alone for read-only verification.

## Native release

[Package Native Plugin Targets](../.github/workflows/package-native-plugin.yml) runs on pushes of `v*` tags and manual dispatch. It requires only repository read access. A full-history redline scan, the rule audit, native schema checks and Python tests run before any upload.

| Rust target | Installed binary directory |
| --- | --- |
| `x86_64-unknown-linux-gnu` | `bin/linux-x86_64/` |
| `aarch64-unknown-linux-gnu` | `bin/linux-aarch64/` |
| `aarch64-apple-darwin` | `bin/macos-aarch64/` |
| `x86_64-pc-windows-msvc` | `bin/windows-x86_64/` |

Each native runner tests the Rust workspace, builds from `Cargo.lock`, runs both health checks and verifies a single-target stamp for each package. The release profile trims source paths. Before upload the stamper checks the binary for absolute paths to the build workspace, home directory, tool caches and runner temporary directory. The short-lived `bin-*` artifacts transfer the verified inputs to the final job.

The packaging job verifies all four input digests and executable headers. It stamps fresh copies of each manifest twice in opposite target orders and compares the bytes. It reopens each ZIP and checks the length and SHA-256 of every binary against the embedded manifest. This guarantees deterministic stamps for identical inputs. Compiler output may change with the toolchain or platform SDK.

Download the `native-plugins` workflow artifact and unpack its outer archive. Run `sha256sum -c SHA256SUMS` beside `pt-api-adapters.zip` and `pt-api-adapters-ext.zip`. Each ZIP contains its own v1 manifest at the root, build instructions, a README, the license, icon, schemas and all four binaries. The core ZIP also includes the native site catalog and its schema. The workflow leaves the repository manifests unchanged and does not create a tag or release.

To verify a local Linux x86-64 build, run the following from the repository root. For a multi-target stamp, supply every `--target os:arch:binary_path` on both invocations. Verification rejects extra targets as well as missing ones.

```bash
work=$(mktemp -d)
for package in pt-api-adapters pt-api-adapters-ext; do
  cp "plugins/$package/landrive.plugin.json" "$work/$package.json"
done
stamp=(uv run --locked python scripts/stamp_native_targets.py
  --manifest "$work/pt-api-adapters.json" --manifest "$work/pt-api-adapters-ext.json"
  --sites plugins/pt-api-adapters/sites.v1.json --verify-egress
  --target linux:x86_64:target/release/landrive-plugin-pt-api-adapters)
"${stamp[@]}" --stamp
"${stamp[@]}" --verify
```

## Sealed rules

`src/landrive_pt_sites/sealed_pack.py` stores private rules in `pack/sealed-rules.v1.bin`. The public manifest can reference this file through `sealed_pack` with the format `ldpk1-aes256gcm`. Use a fresh 32-byte key for tests via `generate_ephemeral_dek()`. Production keys belong in the configured secret store.

| Offset | Length | Contents |
| --- | --- | --- |
| 0 | 6 | `LDPK1` followed by a zero byte |
| 6 | 2 | Little-endian format version 1 |
| 8 | 1 | ASCII key ID length `L`, from 1 to 32 |
| 9 | `L` | Key ID |
| `9 + L` | 12 | Fresh random nonce |
| `21 + L` | Remaining bytes | Ciphertext followed by a 16-byte GCM tag |

The header through the key ID is authenticated as additional data. The UTF-8 JSON envelope contains `schema` (`sealed-indexer-pack@1`), `key_id`, `plaintext_sha256` and `sites`. The plaintext digest covers the sites sorted by ID, encoded in compact UTF-8 JSON with sorted object keys. An unchanged payload can reuse an existing verified container. New encryption always uses a fresh nonce.

A keyless check validates containment, header, file size and ciphertext digest. It cannot authenticate the GCM tag. For full verification, supply the key through `--dek-env` or `--dek-file`. Keep any plaintext input or export outside the checkout.

```sh
uv run --locked landrive-pt-sites sealed-pack inspect --pack-dir plugins/pt-sites-pack/pack
uv run --locked landrive-pt-sites sealed-pack verify --pack-dir plugins/pt-sites-pack/pack
uv run --locked landrive-pt-sites validate --pack-dir plugins/pt-sites-pack/pack \
  --audit-rules --dek-env INDEXERS_SEALED_DEK_B64
uv run --locked landrive-pt-sites sealed-pack build --source-dir "$RULE_SOURCE" \
  --pack-dir plugins/pt-sites-pack/pack --dek-env INDEXERS_SEALED_DEK_B64
uv run --locked landrive-pt-sites sealed-pack sync-private --private-source-dir "$STAGED_SOURCE" \
  --pack-dir plugins/pt-sites-pack/pack --dek-env INDEXERS_SEALED_DEK_B64
uv run --locked landrive-pt-sites sealed-pack check-changed-paths --repo-root .
```

The [weekly sealed sync](../.github/workflows/weekly-sealed-sync.yml) runs on Sunday at 20:30 UTC or by manual dispatch. Use dry-run mode on feature branches. Source access is read-only. Only `sites/`, `overrides/` and `config.json` enter the staging area. The sync applies exclusions and overrides and skips exact public duplicates. Only the sealed binary, pack manifest and plugin manifest may change. The keyed rule audit runs in this workflow. Pull request and native release jobs receive no private source credentials or decryption key.

## Updating public rules

The [weekly public sync](../.github/workflows/weekly-sync.yml) combines HTTPS upstream Cardigann YAML definitions with `overrides/site-overrides.yml` (the optional `extra-sites/` overlay directory is kept empty in the public repository; private-segment rules ship in the encrypted sealed pack). The sync command below fetches upstream data. The local converter accepts `compat-site-schema` and `external-site-json`. Run the local checks before submitting generated changes.

```sh
uv run --locked landrive-pt-sites sync-upstream \
  --extra-sites-dir extra-sites --output-dir plugins/pt-sites-pack/pack
uv run --locked landrive-pt-sites convert --source-dir "$RULE_SOURCE" \
  --format compat-site-schema --target site-pack --profile all --output-dir "$RULE_OUTPUT"
```

## Rights and removal

If any content infringes your rights, open an issue or contact the maintainers for removal.
