"""Sealed private-rules pack (`ldpk1-aes256gcm`) encryption, decryption, inspection, and validation.

Binary container layout (byte-for-byte aligned with LanDrive host `ldpk1` loader):
    Offset  Length  Field
    0       6       magic = ASCII b"LDPK1\\x00"
    6       2       format_version = u16 little-endian (1)
    8       1       key_id_len = u8 (1..=32, e.g. 2 for "k1")
    9       L       key_id = ASCII bytes (e.g. b"k1")
    9+L     12      nonce = fresh 12-byte cryptographic random per encryption
    21+L    N       ciphertext || 16-byte GCM authentication tag

AES-256-GCM AAD is the exact header prefix bytes `raw[:9 + key_id_len]`
(magic || format_version || key_id_len || key_id), which is 11 bytes for key_id="k1".

Plaintext UTF-8 JSON envelope:
    {
      "key_id": "k1",
      "plaintext_sha256": "<sha256 of canonical sites JSON>",
      "schema": "sealed-indexer-pack@1",
      "sites": [ ... ]
    }

`plaintext_sha256` is the SHA-256 hex digest of the canonical UTF-8 JSON serialization
of `sites` (`json.dumps(sorted_sites, ensure_ascii=False, separators=(",", ":"), sort_keys=True)`).
Because the outer envelope uses the exact same canonical serialization, the `"sites"` JSON
slice inside the envelope matches `plaintext_sha256` byte-for-byte across Python and Rust.
"""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
import json
import os
from pathlib import Path
import struct
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from landrive_pt_sites.artifacts import parse_json_object, read_bounded
from landrive_pt_sites.audit import audit_rules
from landrive_pt_sites.models import (
    DEFAULT_SEALED_KEY_ID,
    LOWER_HEX_64_RE,
    MAX_SEALED_PACK_BYTES,
    MAX_SITE_PACK_BYTES,
    SCHEMA_VERSION,
    SEALED_KEY_ID_RE,
    SEALED_PACK_DEFAULT_MANIFEST_FILE,
    SEALED_PACK_FILE_RE,
    SEALED_PACK_FORMAT_ID,
    SEALED_PACK_SCHEMA,
    ValidationError,
    compute_sha256,
    validate_catalog,
    validate_manifest,
    validate_sealed_pack_metadata,
    validate_site_definition,
)
from landrive_pt_sites.security import normalize_public_domain, scan_output_redlines
from landrive_pt_sites.sync import (
    _atomic_write_bytes,
    _prune_site_defaults,
    derive_egress_allowlist,
    sync_plugin_manifest_egress_allowlist,
)

SEALED_PACK_MAGIC = b"LDPK1\x00"
SEALED_PACK_FORMAT_VERSION = 1
SEALED_PACK_NONCE_BYTES = 12
SEALED_PACK_TAG_BYTES = 16
SEALED_PACK_DEK_BYTES = 32
SEALED_PACK_DEFAULT_FILENAME = "sealed-rules.v1.bin"
MAX_DEK_FILE_BYTES = 1024
_ENVELOPE_KEYS = frozenset({"schema", "key_id", "plaintext_sha256", "sites"})


@dataclass(frozen=True)
class SealedPackHeader:
    """Parsed header and framing sections of an `ldpk1` sealed pack container."""

    magic: bytes
    format_version: int
    key_id: str
    header_bytes: bytes
    nonce: bytes
    ciphertext_with_tag: bytes
    byte_length: int
    sha256: str


@dataclass(frozen=True)
class SealedPackBuildResult:
    """Result of building or reusing a sealed pack container."""

    binary_bytes: bytes
    metadata: dict[str, Any]
    plaintext_sha256: str
    site_count: int
    key_id: str
    skipped_reencryption: bool
    skipped_public_duplicates: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "metadata": dict(self.metadata),
            "plaintext_sha256": self.plaintext_sha256,
            "site_count": self.site_count,
            "key_id": self.key_id,
            "skipped_reencryption": self.skipped_reencryption,
            "skipped_public_duplicates": self.skipped_public_duplicates,
        }


@dataclass(frozen=True)
class SealedPackPayload:
    """Verified and decrypted payload extracted from an `ldpk1` sealed pack."""

    schema: str
    key_id: str
    plaintext_sha256: str
    sites: list[dict[str, Any]]
    header: SealedPackHeader

    def to_envelope_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "key_id": self.key_id,
            "plaintext_sha256": self.plaintext_sha256,
            "sites": self.sites,
        }


def generate_ephemeral_dek() -> bytes:
    """Generates a cryptographically random 32-byte AES-256 DEK (suitable for tests or key provisioning)."""
    return os.urandom(SEALED_PACK_DEK_BYTES)


def validate_dek(dek_bytes: bytes) -> bytes:
    """Validates that `dek_bytes` is a non-zero 32-byte AES-256 key."""
    if not isinstance(dek_bytes, (bytes, bytearray)):
        raise ValidationError("DEK must be bytes")
    raw = bytes(dek_bytes)
    if len(raw) != SEALED_PACK_DEK_BYTES:
        raise ValidationError(f"DEK must be exactly {SEALED_PACK_DEK_BYTES} bytes")
    if raw == b"\x00" * SEALED_PACK_DEK_BYTES:
        raise ValidationError("all-zero DEK is rejected")
    return raw


def decode_dek(raw: bytes | str) -> bytes:
    """Decodes a 32-byte DEK from raw 32-byte binary, 64-char hex text, or Base64 text.

    Error messages intentionally never echo the supplied key material.
    """
    if isinstance(raw, (bytes, bytearray)):
        raw_bytes = bytes(raw)
        if len(raw_bytes) == SEALED_PACK_DEK_BYTES:
            return validate_dek(raw_bytes)
        try:
            text = raw_bytes.decode("ascii")
        except UnicodeDecodeError as exc:
            raise ValidationError(
                "invalid DEK bytes: expected 32 raw bytes, 64-char hex, or Base64-encoded 32-byte key"
            ) from exc
    elif isinstance(raw, str):
        text = raw
    else:
        raise ValidationError("DEK input must be bytes or str")

    cleaned = text.strip()
    if not cleaned:
        raise ValidationError("DEK input is empty")

    if len(cleaned) == 64:
        try:
            return validate_dek(bytes.fromhex(cleaned))
        except ValueError:
            pass

    try:
        decoded = base64.b64decode(cleaned.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError, ValueError) as exc:
        raise ValidationError(
            "invalid DEK encoding: expected 32 raw bytes, 64-char hex, or Base64-encoded 32-byte key"
        ) from exc

    if len(decoded) != SEALED_PACK_DEK_BYTES:
        raise ValidationError(
            f"invalid DEK decoded length: expected {SEALED_PACK_DEK_BYTES} bytes"
        )
    return validate_dek(decoded)


def load_dek(*, dek_file: Path | None = None, dek_env: str | None = None) -> bytes:
    """Loads and validates a 32-byte DEK from either a file or an environment variable."""
    if (dek_file is None) == (dek_env is None):
        raise ValidationError("specify exactly one of --dek-file or --dek-env")
    if dek_file is not None:
        return decode_dek(read_bounded(dek_file, MAX_DEK_FILE_BYTES))

    assert dek_env is not None
    env_name = dek_env.strip()
    if not env_name:
        raise ValidationError("DEK environment variable name cannot be empty")
    env_val = os.environ.get(env_name)
    if env_val is None or not env_val.strip():
        raise ValidationError(f"DEK environment variable '{env_name}' is not set or empty")
    return decode_dek(env_val)


def canonical_sites_json_bytes(sites: list[dict[str, Any]]) -> bytes:
    """Returns deterministic canonical UTF-8 JSON bytes for a sorted list of `SiteDefinition` objects."""
    return json.dumps(sites, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")


def compute_canonical_sites_sha256(sites: list[dict[str, Any]]) -> str:
    """Computes the canonical `plaintext_sha256` digest over a sorted list of `SiteDefinition` objects."""
    return compute_sha256(canonical_sites_json_bytes(sites))


def prepare_canonical_sealed_sites(
    site_defs: list[dict[str, Any]],
    *,
    compact: bool = True,
    allow_test_invalid: bool = False,
    enforce_site_limit: bool = True,
) -> tuple[list[dict[str, Any]], bytes, str]:
    """Validates, deduplicates (fail-closed), prunes, sorts, and hashes `SiteDefinition` rules."""
    if not isinstance(site_defs, list):
        raise ValidationError("site_defs must be a list")

    by_id: dict[str, dict[str, Any]] = {}
    for site in site_defs:
        validate_site_definition(site, allow_test_invalid=allow_test_invalid)
        sid = site["id"]
        if sid in by_id:
            raise ValidationError(f"duplicate site id in sealed rules: '{sid}'")
        by_id[sid] = _prune_site_defaults(site) if compact else dict(site)

    sorted_sites = [by_id[k] for k in sorted(by_id)]
    validate_catalog(
        {"schema_version": SCHEMA_VERSION, "sites": sorted_sites},
        allow_test_invalid=allow_test_invalid,
        enforce_site_limit=enforce_site_limit,
    )

    canonical_bytes = canonical_sites_json_bytes(sorted_sites)
    redline_hits = scan_output_redlines(canonical_bytes.decode("utf-8"), parsed_obj=sorted_sites)
    if redline_hits:
        raise ValidationError(f"sealed rules failed redline scan: {', '.join(redline_hits)}")
    return sorted_sites, canonical_bytes, compute_sha256(canonical_bytes)


def _build_header_bytes(key_id: str) -> bytes:
    if not isinstance(key_id, str) or not SEALED_KEY_ID_RE.fullmatch(key_id):
        raise ValidationError(f"invalid sealed pack key_id: {key_id!r}")
    key_id_bytes = key_id.encode("ascii")
    return SEALED_PACK_MAGIC + struct.pack("<HB", SEALED_PACK_FORMAT_VERSION, len(key_id_bytes)) + key_id_bytes


def parse_sealed_pack_binary(raw: bytes) -> SealedPackHeader:
    """Parses and structurally validates the binary `ldpk1` header without decrypting."""
    if not isinstance(raw, (bytes, bytearray)):
        raise ValidationError("sealed pack binary must be bytes")
    data = bytes(raw)
    if len(data) > MAX_SEALED_PACK_BYTES:
        raise ValidationError(
            f"sealed pack binary ({len(data)} bytes) exceeds MAX_SEALED_PACK_BYTES={MAX_SEALED_PACK_BYTES}"
        )
    if len(data) < 9:
        raise ValidationError("sealed pack binary is truncated before fixed header")
    magic = data[:6]
    if magic != SEALED_PACK_MAGIC:
        raise ValidationError("invalid sealed pack magic header")
    format_version, key_id_len = struct.unpack("<HB", data[6:9])
    if format_version != SEALED_PACK_FORMAT_VERSION:
        raise ValidationError(
            f"unsupported sealed pack format_version: {format_version} (expected {SEALED_PACK_FORMAT_VERSION})"
        )
    if not (1 <= key_id_len <= 32):
        raise ValidationError(f"invalid sealed pack key_id_len: {key_id_len}")

    header_end = 9 + key_id_len
    min_total = header_end + SEALED_PACK_NONCE_BYTES + SEALED_PACK_TAG_BYTES
    if len(data) <= min_total:
        raise ValidationError("sealed pack binary is truncated or has no ciphertext")

    try:
        key_id = data[9:header_end].decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValidationError("sealed pack key_id is not valid ASCII") from exc
    if not SEALED_KEY_ID_RE.fullmatch(key_id):
        raise ValidationError(f"invalid sealed pack key_id: {key_id!r}")

    header_bytes = data[:header_end]
    nonce = data[header_end : header_end + SEALED_PACK_NONCE_BYTES]
    ciphertext_with_tag = data[header_end + SEALED_PACK_NONCE_BYTES :]
    return SealedPackHeader(
        magic=magic,
        format_version=format_version,
        key_id=key_id,
        header_bytes=header_bytes,
        nonce=nonce,
        ciphertext_with_tag=ciphertext_with_tag,
        byte_length=len(data),
        sha256=compute_sha256(data),
    )


def inspect_sealed_metadata(data: bytes | Path) -> dict[str, Any]:
    """Inspects an `ldpk1` binary container from bytes or path without requiring a DEK."""
    raw = read_bounded(data, MAX_SEALED_PACK_BYTES) if isinstance(data, Path) else data
    header = parse_sealed_pack_binary(raw)
    return {
        "format": SEALED_PACK_FORMAT_ID,
        "format_version": header.format_version,
        "key_id": header.key_id,
        "header_bytes": len(header.header_bytes),
        "nonce_bytes": len(header.nonce),
        "ciphertext_bytes": len(header.ciphertext_with_tag) - SEALED_PACK_TAG_BYTES,
        "tag_bytes": SEALED_PACK_TAG_BYTES,
        "byte_length": header.byte_length,
        "sha256": header.sha256,
    }


def decrypt_sealed_pack(
    data: bytes | Path,
    dek_bytes: bytes,
    *,
    expected_metadata: dict[str, Any] | None = None,
    allow_test_invalid: bool = False,
    enforce_site_limit: bool = True,
) -> SealedPackPayload:
    """Decrypts and fail-closed verifies an `ldpk1-aes256gcm` sealed rules binary."""
    raw = read_bounded(data, MAX_SEALED_PACK_BYTES) if isinstance(data, Path) else data
    dek = validate_dek(dek_bytes)
    header = parse_sealed_pack_binary(raw)

    if expected_metadata is not None:
        validate_sealed_pack_metadata(expected_metadata, enforce_site_limit=enforce_site_limit)
        if header.byte_length != expected_metadata["byte_length"]:
            raise ValidationError(
                f"sealed pack byte_length mismatch: {header.byte_length} != {expected_metadata['byte_length']}"
            )
        if header.sha256 != expected_metadata["sha256"]:
            raise ValidationError("sealed pack sha256 mismatch against manifest metadata")
        if header.key_id != expected_metadata["key_id"]:
            raise ValidationError(
                f"sealed pack key_id mismatch: binary '{header.key_id}' != manifest '{expected_metadata['key_id']}'"
            )

    try:
        plaintext_bytes = AESGCM(dek).decrypt(
            header.nonce,
            header.ciphertext_with_tag,
            header.header_bytes,
        )
    except InvalidTag as exc:
        raise ValidationError(
            "sealed pack decryption failed: authentication tag, key, or AAD mismatch"
        ) from exc

    envelope = parse_json_object(plaintext_bytes)

    if set(envelope) != _ENVELOPE_KEYS:
        raise ValidationError("sealed pack envelope keys mismatch")
    if envelope["schema"] != SEALED_PACK_SCHEMA:
        raise ValidationError("unsupported sealed pack schema")
    if envelope["key_id"] != header.key_id:
        raise ValidationError("sealed pack key_id mismatch between header and envelope")

    declared_plaintext_sha = envelope["plaintext_sha256"]
    if not isinstance(declared_plaintext_sha, str) or not LOWER_HEX_64_RE.fullmatch(declared_plaintext_sha):
        raise ValidationError("invalid sealed pack envelope plaintext_sha256")

    sites = envelope["sites"]
    try:
        validate_catalog(
            {"schema_version": SCHEMA_VERSION, "sites": sites},
            allow_test_invalid=allow_test_invalid,
            enforce_site_limit=enforce_site_limit,
        )
        actual_plaintext_sha = compute_canonical_sites_sha256(sites)
    except ValueError:
        # Catalog diagnostics can contain private site IDs, domains and rules.
        raise ValidationError("sealed pack sites failed v1 validation") from None
    if actual_plaintext_sha != declared_plaintext_sha:
        raise ValidationError("sealed pack plaintext_sha256 mismatch against canonical sites payload")

    if expected_metadata is not None:
        if actual_plaintext_sha != expected_metadata["plaintext_sha256"]:
            raise ValidationError("sealed pack plaintext_sha256 mismatch against manifest metadata")
        if len(sites) != expected_metadata["site_count"]:
            raise ValidationError(
                f"sealed pack site_count mismatch: {len(sites)} != {expected_metadata['site_count']}"
            )

    redline_hits = scan_output_redlines(plaintext_bytes.decode("utf-8"), parsed_obj=envelope)
    if redline_hits:
        raise ValidationError(f"sealed pack plaintext failed redline scan: {', '.join(redline_hits)}")

    return SealedPackPayload(
        schema=envelope["schema"],
        key_id=envelope["key_id"],
        plaintext_sha256=actual_plaintext_sha,
        sites=sites,
        header=header,
    )


def _can_reuse_existing_sealed_pack(
    *,
    existing_binary: bytes | None,
    existing_metadata: dict[str, Any] | None,
    dek: bytes,
    key_id: str,
    manifest_file: str,
    plaintext_sha256: str,
    site_count: int,
    allow_test_invalid: bool,
    enforce_site_limit: bool,
) -> bool:
    if existing_binary is None or existing_metadata is None:
        return False
    try:
        validate_sealed_pack_metadata(existing_metadata, enforce_site_limit=enforce_site_limit)
    except ValidationError:
        return False
    if (
        existing_metadata["file"] != manifest_file
        or existing_metadata["format"] != SEALED_PACK_FORMAT_ID
        or existing_metadata["key_id"] != key_id
        or existing_metadata["plaintext_sha256"] != plaintext_sha256
        or existing_metadata["site_count"] != site_count
    ):
        return False
    try:
        payload = decrypt_sealed_pack(
            existing_binary,
            dek,
            expected_metadata=existing_metadata,
            allow_test_invalid=allow_test_invalid,
            enforce_site_limit=enforce_site_limit,
        )
    except ValidationError:
        return False
    return payload.plaintext_sha256 == plaintext_sha256 and payload.key_id == key_id


def build_sealed_pack(
    site_defs: list[dict[str, Any]],
    dek_bytes: bytes,
    key_id: str = DEFAULT_SEALED_KEY_ID,
    *,
    manifest_file: str = SEALED_PACK_DEFAULT_MANIFEST_FILE,
    compact: bool = True,
    existing_binary: bytes | None = None,
    existing_metadata: dict[str, Any] | None = None,
    force: bool = False,
    allow_test_invalid: bool = False,
    enforce_site_limit: bool = True,
) -> SealedPackBuildResult:
    """Builds an `ldpk1-aes256gcm` sealed pack or skips re-encryption when `plaintext_sha256` is unchanged."""
    dek = validate_dek(dek_bytes)
    header_bytes = _build_header_bytes(key_id)
    if not isinstance(manifest_file, str) or not SEALED_PACK_FILE_RE.fullmatch(manifest_file):
        raise ValidationError(f"invalid sealed pack manifest file path: {manifest_file!r}")

    sorted_sites, _canonical_bytes, plaintext_sha256 = prepare_canonical_sealed_sites(
        site_defs,
        compact=compact,
        allow_test_invalid=allow_test_invalid,
        enforce_site_limit=enforce_site_limit,
    )

    if not force and _can_reuse_existing_sealed_pack(
        existing_binary=existing_binary,
        existing_metadata=existing_metadata,
        dek=dek,
        key_id=key_id,
        manifest_file=manifest_file,
        plaintext_sha256=plaintext_sha256,
        site_count=len(sorted_sites),
        allow_test_invalid=allow_test_invalid,
        enforce_site_limit=enforce_site_limit,
    ):
        assert existing_binary is not None and existing_metadata is not None
        return SealedPackBuildResult(
            binary_bytes=bytes(existing_binary),
            metadata=dict(existing_metadata),
            plaintext_sha256=plaintext_sha256,
            site_count=len(sorted_sites),
            key_id=key_id,
            skipped_reencryption=True,
        )

    envelope = {
        "schema": SEALED_PACK_SCHEMA,
        "key_id": key_id,
        "plaintext_sha256": plaintext_sha256,
        "sites": sorted_sites,
    }
    plaintext_text = json.dumps(envelope, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    redline_hits = scan_output_redlines(plaintext_text, parsed_obj=envelope)
    if redline_hits:
        raise ValidationError(f"sealed pack envelope failed redline scan: {', '.join(redline_hits)}")
    plaintext_bytes = plaintext_text.encode("utf-8")

    nonce = os.urandom(SEALED_PACK_NONCE_BYTES)
    ciphertext_with_tag = AESGCM(dek).encrypt(nonce, plaintext_bytes, header_bytes)
    binary_bytes = header_bytes + nonce + ciphertext_with_tag
    if len(binary_bytes) > MAX_SEALED_PACK_BYTES:
        raise ValidationError(
            f"sealed pack binary ({len(binary_bytes)} bytes) exceeds MAX_SEALED_PACK_BYTES={MAX_SEALED_PACK_BYTES}"
        )

    metadata: dict[str, Any] = {
        "file": manifest_file,
        "format": SEALED_PACK_FORMAT_ID,
        "key_id": key_id,
        "sha256": compute_sha256(binary_bytes),
        "byte_length": len(binary_bytes),
        "plaintext_sha256": plaintext_sha256,
        "site_count": len(sorted_sites),
    }
    validate_sealed_pack_metadata(metadata, enforce_site_limit=enforce_site_limit)
    return SealedPackBuildResult(
        binary_bytes=binary_bytes,
        metadata=metadata,
        plaintext_sha256=plaintext_sha256,
        site_count=len(sorted_sites),
        key_id=key_id,
        skipped_reencryption=False,
    )


def resolve_sealed_pack_path(pack_dir: Path, manifest_file: str, *, require_exists: bool = True) -> Path:
    """Safely resolves a validated `pack/<name>.bin` reference inside `pack_dir` (blocking symlink escapes)."""
    if not isinstance(manifest_file, str) or not SEALED_PACK_FILE_RE.fullmatch(manifest_file):
        raise ValidationError(f"invalid sealed_pack.file: {manifest_file!r}")
    filename = manifest_file.split("/", 1)[1]
    root = pack_dir.resolve()
    candidate = pack_dir / filename
    if candidate.is_symlink():
        raise ValidationError("refusing a symlink as the sealed pack file")
    if require_exists:
        if not candidate.exists():
            raise ValidationError("sealed pack file missing")
        resolved = candidate.resolve(strict=True)
        if not resolved.is_relative_to(root):
            raise ValidationError("sealed pack file escapes pack directory via symlink")
        if not resolved.is_file():
            raise ValidationError("sealed pack path is not a regular file")
        return resolved
    return candidate


def validate_sealed_pack_in_dir(
    pack_dir: Path,
    sealed_metadata: dict[str, Any],
    *,
    dek_bytes: bytes | None = None,
    public_site_count: int = 0,
    plugin_manifest: dict[str, Any] | None = None,
    audit_public_sites: list[dict[str, Any]] | None = None,
    allow_test_invalid: bool = False,
    enforce_site_limit: bool = True,
) -> dict[str, Any]:
    """Validates a sealed pack file referenced by `site-pack.manifest.json`.

    Without `dek_bytes`, validates metadata schema, file containment, byte length, SHA-256,
    and binary `ldpk1` header alignment. With `dek_bytes`, additionally performs full AES-256-GCM
    decryption, AAD/tag verification, `plaintext_sha256` verification, per-site schema checks,
    redline checks, and optional `egress_allowlist` coverage checks.
    """
    validate_sealed_pack_metadata(
        sealed_metadata,
        public_site_count=public_site_count,
        enforce_site_limit=enforce_site_limit,
    )
    sealed_path = resolve_sealed_pack_path(pack_dir, sealed_metadata["file"], require_exists=True)
    raw = read_bounded(sealed_path, MAX_SEALED_PACK_BYTES)
    header = parse_sealed_pack_binary(raw)
    if header.byte_length != sealed_metadata["byte_length"]:
        raise ValidationError(
            f"sealed pack byte_length mismatch: {header.byte_length} != {sealed_metadata['byte_length']}"
        )
    if header.sha256 != sealed_metadata["sha256"]:
        raise ValidationError(
            f"sealed pack sha256 mismatch: {header.sha256} != {sealed_metadata['sha256']}"
        )
    if header.key_id != sealed_metadata["key_id"]:
        raise ValidationError(
            f"sealed pack key_id mismatch: binary '{header.key_id}' != manifest '{sealed_metadata['key_id']}'"
        )

    decrypted_verified = False
    if dek_bytes is not None:
        payload = decrypt_sealed_pack(
            raw,
            dek_bytes,
            expected_metadata=sealed_metadata,
            allow_test_invalid=allow_test_invalid,
            enforce_site_limit=enforce_site_limit,
        )
        decrypted_verified = True
        if audit_public_sites is not None:
            if plugin_manifest is None:
                raise ValidationError("rule audit requires the plugin manifest")
            audit_rules(
                audit_public_sites + payload.sites,
                plugin_manifest,
                allow_test_invalid=allow_test_invalid,
            )
        elif plugin_manifest is not None:
            allowlisted = {
                normalize_public_domain(entry["domain"], allow_test_invalid=allow_test_invalid)
                for entry in plugin_manifest.get("egress_allowlist", [])
            }
            required = derive_egress_allowlist(payload.sites, allow_test_invalid=allow_test_invalid)
            missing_domains = {entry["domain"] for entry in required} - allowlisted
            if missing_domains:
                raise ValidationError(
                    f"plugin manifest egress_allowlist missing {len(missing_domains)} sealed site domain(s)"
                )

    return {
        "file": sealed_metadata["file"],
        "format": sealed_metadata["format"],
        "key_id": header.key_id,
        "byte_length": header.byte_length,
        "sha256": header.sha256,
        "plaintext_sha256": sealed_metadata["plaintext_sha256"],
        "site_count": sealed_metadata["site_count"],
        "decrypted_verified": decrypted_verified,
    }


def write_sealed_pack_to_dir(
    site_defs: list[dict[str, Any]],
    pack_dir: Path,
    dek_bytes: bytes,
    *,
    key_id: str = DEFAULT_SEALED_KEY_ID,
    manifest_file: str = SEALED_PACK_DEFAULT_MANIFEST_FILE,
    compact: bool = True,
    force: bool = False,
    plugin_manifest_path: Path | None = None,
    allow_test_invalid: bool = False,
    enforce_site_limit: bool = True,
) -> SealedPackBuildResult:
    """Builds or reuses `sealed-rules.v1.bin` in `pack_dir` and mounts `sealed_pack` on `site-pack.manifest.json`.

    Sites whose ID already exists in `site-pack.v1.json` are skipped (public catalog takes precedence).
    """
    catalog_path = pack_dir / "site-pack.v1.json"
    manifest_path = pack_dir / "site-pack.manifest.json"
    if not catalog_path.is_file() or not manifest_path.is_file():
        raise ValidationError(f"pack directory missing site-pack.v1.json or site-pack.manifest.json: {pack_dir}")

    catalog_bytes = read_bounded(catalog_path, MAX_SITE_PACK_BYTES)
    catalog = parse_json_object(catalog_bytes)
    manifest_bytes = read_bounded(manifest_path, MAX_SITE_PACK_BYTES)
    manifest = parse_json_object(manifest_bytes)
    validate_manifest(
        manifest,
        catalog_bytes,
        catalog,
        allow_test_invalid=allow_test_invalid,
        enforce_site_limit=enforce_site_limit,
    )

    public_ids = {site["id"] for site in catalog["sites"]}
    seen_sealed_ids: set[str] = set()
    filtered_sites: list[dict[str, Any]] = []
    skipped_public_duplicates = 0
    for site in site_defs:
        validate_site_definition(site, allow_test_invalid=allow_test_invalid)
        sid = site["id"]
        if sid in seen_sealed_ids:
            raise ValidationError(f"duplicate site id in sealed rules: '{sid}'")
        seen_sealed_ids.add(sid)
        if sid in public_ids:
            skipped_public_duplicates += 1
            continue
        filtered_sites.append(site)

    existing_metadata = manifest.get("sealed_pack")
    existing_binary: bytes | None = None
    dest_path = resolve_sealed_pack_path(pack_dir, manifest_file, require_exists=False)
    if existing_metadata is not None and dest_path.is_file():
        existing_binary = read_bounded(dest_path, MAX_SEALED_PACK_BYTES)

    result = build_sealed_pack(
        filtered_sites,
        dek_bytes,
        key_id=key_id,
        manifest_file=manifest_file,
        compact=compact,
        existing_binary=existing_binary,
        existing_metadata=existing_metadata,
        force=force,
        allow_test_invalid=allow_test_invalid,
        enforce_site_limit=enforce_site_limit,
    )

    updated_manifest = dict(manifest)
    updated_manifest["sealed_pack"] = result.metadata
    validate_manifest(
        updated_manifest,
        catalog_bytes,
        catalog,
        allow_test_invalid=allow_test_invalid,
        enforce_site_limit=enforce_site_limit,
    )
    updated_manifest_text = json.dumps(updated_manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    redline_hits = scan_output_redlines(updated_manifest_text, parsed_obj=updated_manifest)
    if redline_hits:
        raise ValidationError(f"updated manifest failed redline scan: {', '.join(redline_hits)}")

    if not result.skipped_reencryption:
        _atomic_write_bytes(dest_path, result.binary_bytes)

    updated_manifest_bytes = updated_manifest_text.encode("utf-8")
    if updated_manifest_bytes != manifest_bytes:
        _atomic_write_bytes(manifest_path, updated_manifest_bytes)

    if plugin_manifest_path is not None and plugin_manifest_path.is_file():
        sync_plugin_manifest_egress_allowlist(
            plugin_manifest_path,
            catalog,
            extra_sites=filtered_sites,
            allow_test_invalid=allow_test_invalid,
        )

    return SealedPackBuildResult(
        binary_bytes=result.binary_bytes,
        metadata=result.metadata,
        plaintext_sha256=result.plaintext_sha256,
        site_count=result.site_count,
        key_id=result.key_id,
        skipped_reencryption=result.skipped_reencryption,
        skipped_public_duplicates=skipped_public_duplicates,
    )
