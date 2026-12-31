"""Tests for ldpk1-aes256gcm sealed private-rules pack encryption, decryption, validation, and CLI.

All tests generate random ephemeral 32-byte DEKs per test run and never embed production keys.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import struct
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import pytest

from landrive_pt_sites.cli import main as cli_main
from landrive_pt_sites.models import (
    DEFAULT_SEALED_KEY_ID,
    MAX_CATALOG_SITES,
    SEALED_PACK_DEFAULT_MANIFEST_FILE,
    SEALED_PACK_FORMAT_ID,
    SEALED_PACK_SCHEMA,
    ValidationError,
    validate_manifest,
    validate_plugin_manifest,
    validate_sealed_pack_metadata,
)
from landrive_pt_sites.sealed_pack import (
    SEALED_PACK_FORMAT_VERSION,
    SEALED_PACK_MAGIC,
    SEALED_PACK_NONCE_BYTES,
    SEALED_PACK_TAG_BYTES,
    build_sealed_pack,
    compute_canonical_sites_sha256,
    decode_dek,
    decrypt_sealed_pack,
    generate_ephemeral_dek,
    inspect_sealed_metadata,
    load_dek,
    parse_sealed_pack_binary,
    validate_sealed_pack_in_dir,
    write_sealed_pack_to_dir,
)
from landrive_pt_sites.sync import write_verified_pack


def _sample_site(site_id: str, domain: str, *, mirror: str | None = None, name: str | None = None) -> dict[str, Any]:
    return {
        "id": site_id,
        "name": name or f"Site {site_id}",
        "domain": domain,
        "ext_domains": [mirror] if mirror else [],
        "public": False,
        "language": "zh",
        "encoding": "UTF-8",
        "media_type": "all",
        "protocol": "declarative_html",
        "result_num": 100,
        "login_path": "login.php",
        "search": {
            "paths": [{"path": "torrents.php", "media_type": "all", "method": "get"}],
            "params": {"search": "{keyword}"},
        },
        "category": {
            "movie": [{"id": "401", "cat": "Movies"}],
            "tv": [],
            "music": [],
        },
        "torrents": {
            "list_selector": "table.torrents > tr",
            "fields": {"title": {"selector": "a.title"}},
        },
    }


def _cardigann_yaml(site_id: str, domain: str, *, title_selector: str = "a.title") -> str:
    return (
        f"id: {site_id}\n"
        f"name: {site_id.title()}\n"
        "language: zh-CN\n"
        "type: private\n"
        "encoding: UTF-8\n"
        "links:\n"
        f"  - https://{domain}/\n"
        "caps:\n"
        "  categorymappings:\n"
        "    - {id: 401, cat: Movies}\n"
        "search:\n"
        "  paths:\n"
        "    - path: torrents.php\n"
        "  rows:\n"
        "    selector: table.torrents > tr\n"
        "  fields:\n"
        "    title:\n"
        f"      selector: {title_selector}\n"
    )


def _sample_plugin_manifest(domains: list[str]) -> dict[str, Any]:
    return {
        "manifest_version": 1,
        "plugin_id": "org.exlany.pt-sites-pack",
        "publisher_id": "org.exlany",
        "version": "0.1.0",
        "host_api_major": 1,
        "config_schema": "schemas/config.json",
        "runtime": {
            "kind": "declarative-pack",
            "engine": "media-rule-engine@1",
            "pack_kind": "pt-resource-pack@1",
            "entry": "pack/site-pack.v1.json",
        },
        "resources": {"max_pack_bytes": 4 * 1024 * 1024},
        "egress_allowlist": [
            {"domain": d, "port": 443, "purpose": "search_and_fetch"}
            for d in sorted(set(domains))
        ],
    }


def test_ldpk1_binary_layout_aad_and_roundtrip_with_ephemeral_key() -> None:
    ephemeral_dek = generate_ephemeral_dek()
    sites = [
        _sample_site("zeta-private", "zeta.example.org", mirror="zeta-m.example.org"),
        _sample_site("alpha-private", "alpha.example.org"),
    ]

    built = build_sealed_pack(sites, ephemeral_dek, key_id=DEFAULT_SEALED_KEY_ID)
    raw = built.binary_bytes

    # Exact byte-for-byte header layout contract for key_id = "k1":
    # 0..6   magic = b"LDPK1\x00"
    # 6..8   format_version = u16 LE (1)
    # 8      key_id_len = u8 (2)
    # 9..11  key_id = b"k1"
    # 11..23 nonce (12B)
    # 23..   ciphertext || 16B tag
    assert raw[0:6] == SEALED_PACK_MAGIC == b"LDPK1\x00"
    assert struct.unpack("<H", raw[6:8])[0] == SEALED_PACK_FORMAT_VERSION == 1
    assert raw[8] == 2
    assert raw[9:11] == b"k1"
    expected_aad = raw[0:11]
    nonce = raw[11:23]
    ciphertext_with_tag = raw[23:]
    assert len(nonce) == SEALED_PACK_NONCE_BYTES == 12
    assert len(ciphertext_with_tag) > SEALED_PACK_TAG_BYTES == 16

    # Direct low-level AESGCM decrypt with the 11-byte header AAD must succeed
    direct_plaintext = AESGCM(ephemeral_dek).decrypt(nonce, ciphertext_with_tag, expected_aad)
    envelope = json.loads(direct_plaintext.decode("utf-8"))
    assert envelope["schema"] == SEALED_PACK_SCHEMA == "sealed-indexer-pack@1"
    assert envelope["key_id"] == "k1"
    assert [s["id"] for s in envelope["sites"]] == ["alpha-private", "zeta-private"]
    assert envelope["plaintext_sha256"] == compute_canonical_sites_sha256(envelope["sites"])

    # Verify outer JSON `"sites"` slice matches canonical sites JSON byte-for-byte (for Rust RawValue parity)
    canonical_sites_text = json.dumps(
        envelope["sites"], ensure_ascii=False, separators=(",", ":"), sort_keys=True
    )
    assert f'"sites":{canonical_sites_text}' in direct_plaintext.decode("utf-8")

    # Metadata contract
    assert built.metadata == {
        "file": SEALED_PACK_DEFAULT_MANIFEST_FILE,
        "format": SEALED_PACK_FORMAT_ID,
        "key_id": "k1",
        "sha256": hashlib.sha256(raw).hexdigest(),
        "byte_length": len(raw),
        "plaintext_sha256": envelope["plaintext_sha256"],
        "site_count": 2,
    }
    assert built.skipped_reencryption is False

    # Inspect works without DEK
    inspected = inspect_sealed_metadata(raw)
    assert inspected["format"] == SEALED_PACK_FORMAT_ID
    assert inspected["format_version"] == 1
    assert inspected["key_id"] == "k1"
    assert inspected["header_bytes"] == 11
    assert inspected["nonce_bytes"] == 12
    assert inspected["tag_bytes"] == 16
    assert inspected["byte_length"] == len(raw)
    assert inspected["sha256"] == built.metadata["sha256"]

    # High-level decrypt round-trip
    payload = decrypt_sealed_pack(raw, ephemeral_dek, expected_metadata=built.metadata)
    assert payload.schema == SEALED_PACK_SCHEMA
    assert payload.key_id == "k1"
    assert payload.plaintext_sha256 == built.plaintext_sha256
    assert [s["id"] for s in payload.sites] == ["alpha-private", "zeta-private"]


def test_fresh_nonces_and_skip_reencryption_when_plaintext_sha256_unchanged() -> None:
    ephemeral_dek = generate_ephemeral_dek()
    sites = [_sample_site("priv-one", "priv1.example.org")]

    first = build_sealed_pack(sites, ephemeral_dek, key_id="k1")
    fresh = build_sealed_pack(sites, ephemeral_dek, key_id="k1")
    # Two independent encryptions must use distinct random nonces and ciphertexts
    assert first.binary_bytes != fresh.binary_bytes
    assert first.binary_bytes[11:23] != fresh.binary_bytes[11:23]
    assert first.plaintext_sha256 == fresh.plaintext_sha256

    # Passing existing binary + metadata skips re-encryption when plaintext_sha256 is unchanged
    reused = build_sealed_pack(
        sites,
        ephemeral_dek,
        key_id="k1",
        existing_binary=first.binary_bytes,
        existing_metadata=first.metadata,
    )
    assert reused.skipped_reencryption is True
    assert reused.binary_bytes == first.binary_bytes
    assert reused.metadata == first.metadata

    # Changing site rules changes plaintext_sha256 and triggers fresh encryption
    modified_sites = [_sample_site("priv-one", "priv1.example.org", name="Renamed Site")]
    updated = build_sealed_pack(
        modified_sites,
        ephemeral_dek,
        key_id="k1",
        existing_binary=first.binary_bytes,
        existing_metadata=first.metadata,
    )
    assert updated.skipped_reencryption is False
    assert updated.plaintext_sha256 != first.plaintext_sha256
    assert updated.binary_bytes != first.binary_bytes

    # Rotating key_id triggers fresh encryption even if plaintext_sha256 is identical
    rotated = build_sealed_pack(
        sites,
        ephemeral_dek,
        key_id="k2",
        existing_binary=first.binary_bytes,
        existing_metadata=first.metadata,
    )
    assert rotated.skipped_reencryption is False
    assert rotated.key_id == "k2"
    assert rotated.plaintext_sha256 == first.plaintext_sha256

    # force=True triggers fresh encryption even if plaintext_sha256 is identical
    forced = build_sealed_pack(
        sites,
        ephemeral_dek,
        key_id="k1",
        existing_binary=first.binary_bytes,
        existing_metadata=first.metadata,
        force=True,
    )
    assert forced.skipped_reencryption is False
    assert forced.binary_bytes != first.binary_bytes


def test_tamper_wrong_key_aad_and_envelope_integrity_fail_closed() -> None:
    ephemeral_dek = generate_ephemeral_dek()
    other_dek = generate_ephemeral_dek()
    sites = [_sample_site("secure-site", "secure.example.org")]
    built = build_sealed_pack(sites, ephemeral_dek, key_id="k1")
    raw = bytearray(built.binary_bytes)

    # 1) Wrong DEK fails tag verification
    with pytest.raises(ValidationError, match="decryption failed"):
        decrypt_sealed_pack(bytes(raw), other_dek)

    # 2) Flip 1 bit in ciphertext/tag fails
    tampered_ct = bytearray(raw)
    tampered_ct[-1] ^= 0x01
    with pytest.raises(ValidationError, match="decryption failed"):
        decrypt_sealed_pack(bytes(tampered_ct), ephemeral_dek)

    # 3) Flip 1 bit in AAD header (key_id "k1" -> "k2") fails GCM AAD check
    tampered_aad = bytearray(raw)
    tampered_aad[10] = ord("2")
    with pytest.raises(ValidationError, match="decryption failed"):
        decrypt_sealed_pack(bytes(tampered_aad), ephemeral_dek)

    # 4) Invalid magic / unsupported version / truncated container rejected before decrypt
    bad_magic = bytearray(raw)
    bad_magic[0] = ord("X")
    with pytest.raises(ValidationError, match="magic"):
        parse_sealed_pack_binary(bytes(bad_magic))

    bad_ver = bytearray(raw)
    bad_ver[6:8] = struct.pack("<H", 2)
    with pytest.raises(ValidationError, match="format_version"):
        parse_sealed_pack_binary(bytes(bad_ver))

    with pytest.raises(ValidationError, match="truncated"):
        parse_sealed_pack_binary(bytes(raw[:20]))

    # 5) Forged valid GCM container with mismatched plaintext_sha256 inside envelope fails closed
    header_bytes = raw[0:11]
    nonce = os.urandom(12)
    bad_envelope = {
        "schema": SEALED_PACK_SCHEMA,
        "key_id": "k1",
        "plaintext_sha256": "0" * 64,
        "sites": [
            {
                "id": "secure-site",
                "name": "Site secure-site",
                "domain": "secure.example.org",
                "torrents": {"list_selector": "table.torrents > tr", "fields": {"title": {"selector": "a.title"}}},
            }
        ],
    }
    forged_ct = AESGCM(ephemeral_dek).encrypt(
        nonce,
        json.dumps(bad_envelope, separators=(",", ":"), sort_keys=True).encode("utf-8"),
        bytes(header_bytes),
    )
    with pytest.raises(ValidationError, match="plaintext_sha256 mismatch"):
        decrypt_sealed_pack(bytes(header_bytes) + nonce + forged_ct, ephemeral_dek)

    # 6) Forged valid GCM container with header/envelope key_id mismatch fails closed
    bad_kid_env = dict(bad_envelope)
    bad_kid_env["key_id"] = "k2"
    bad_kid_env["plaintext_sha256"] = compute_canonical_sites_sha256(bad_envelope["sites"])
    kid_nonce = os.urandom(12)
    forged_kid_ct = AESGCM(ephemeral_dek).encrypt(
        kid_nonce,
        json.dumps(bad_kid_env, separators=(",", ":"), sort_keys=True).encode("utf-8"),
        bytes(header_bytes),
    )
    with pytest.raises(ValidationError, match="key_id mismatch"):
        decrypt_sealed_pack(bytes(header_bytes) + kid_nonce + forged_kid_ct, ephemeral_dek)

    # 7) All-zero DEK and invalid lengths rejected without echoing input
    with pytest.raises(ValidationError, match="all-zero"):
        build_sealed_pack(sites, b"\x00" * 32)
    with pytest.raises(ValidationError, match="32 bytes"):
        build_sealed_pack(sites, b"short")


def test_every_truncation_and_rehashed_container_corruption_fails_closed(tmp_path: Path) -> None:
    key = generate_ephemeral_dek()
    pack = build_sealed_pack([_sample_site("sealed", "sealed.example.org")], key)
    raw = pack.binary_bytes
    for end in range(len(raw)):
        with pytest.raises(ValidationError):
            decrypt_sealed_pack(raw[:end], key)

    path = tmp_path / "sealed-rules.v1.bin"
    path.write_bytes(raw)
    with pytest.raises(ValidationError, match="authentication tag"):
        validate_sealed_pack_in_dir(tmp_path, pack.metadata, dek_bytes=generate_ephemeral_dek())

    # Updating the outer digest cannot repair a modified nonce, ciphertext or tag.
    header_end = len(parse_sealed_pack_binary(raw).header_bytes)
    for offset in (header_end, header_end + SEALED_PACK_NONCE_BYTES, len(raw) - SEALED_PACK_TAG_BYTES, -1):
        damaged = bytearray(raw)
        damaged[offset] ^= 1
        path.write_bytes(damaged)
        metadata = dict(pack.metadata, sha256=hashlib.sha256(damaged).hexdigest())
        assert not validate_sealed_pack_in_dir(tmp_path, metadata)["decrypted_verified"]
        with pytest.raises(ValidationError, match="authentication tag"):
            validate_sealed_pack_in_dir(tmp_path, metadata, dek_bytes=key)


def test_invalid_authenticated_envelopes_do_not_disclose_private_fields() -> None:
    key = generate_ephemeral_dek()
    marker = "synthetic-marker"
    site = _sample_site(marker, "sample.example.org")
    pack = build_sealed_pack([site], key)
    header = parse_sealed_pack_binary(pack.binary_bytes)
    envelope = decrypt_sealed_pack(pack.binary_bytes, key).to_envelope_dict()
    for changes in (
        {"schema": marker},
        {"key_id": marker},
        {"sites": [dict(site, torrents={})]},
        {"sites": [site, site]},
        {"sites": [dict(site, media_type=[])]},
    ):
        nonce = os.urandom(SEALED_PACK_NONCE_BYTES)
        plaintext = json.dumps({**envelope, **changes}).encode("utf-8")
        encrypted = AESGCM(key).encrypt(nonce, plaintext, header.header_bytes)
        with pytest.raises(ValidationError) as error:
            decrypt_sealed_pack(header.header_bytes + nonce + encrypted, key)
        assert marker not in str(error.value)
        assert key.hex() not in str(error.value)


def test_sealed_commands_reject_malformed_metadata_before_accessing_a_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TEST_AUDIT_KEY", generate_ephemeral_dek().hex())
    path = tmp_path / "site-pack.manifest.json"
    for bad in (
        b'{"schema_version":1,"sealed_pack":null}',
        b'{"schema_version":1,"sealed_pack":{},"sealed_pack":{}}',
        b'{"schema_version":1.0,"sealed_pack":{}}',
    ):
        path.write_bytes(bad)
        for action in ("inspect", "decrypt"):
            cmd = ["sealed-pack", action, "--pack-dir", str(tmp_path)]
            if action == "decrypt":
                cmd += ["--dek-env", "TEST_AUDIT_KEY"]
            assert cli_main(cmd) == 1
            output = capsys.readouterr()
            assert not output.out and "Traceback" not in output.err


def test_audit_checks_exact_combined_domains_and_cross_pack_collisions(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    public = _sample_site("public-site", "public.example.org")
    sealed = _sample_site("other-site", "sealed.example.org", mirror="mirror.example.org")
    pack_dir = tmp_path / "pack"
    write_verified_pack([public], pack_dir, profile="all")
    manifest = tmp_path / "landrive.plugin.json"
    manifest.write_text(json.dumps(_sample_plugin_manifest([public["domain"]])), encoding="utf-8")
    key = generate_ephemeral_dek()
    monkeypatch.setenv("TEST_AUDIT_KEY", key.hex())
    write_sealed_pack_to_dir([sealed], pack_dir, key, plugin_manifest_path=manifest)
    cmd = ["validate", "--pack-dir", str(pack_dir), "--audit-rules"]
    assert cli_main(cmd) == 0
    assert json.loads(capsys.readouterr().out)["rule_audit"] == "public-only"
    keyed = [*cmd, "--dek-env", "TEST_AUDIT_KEY"]
    assert cli_main(keyed) == 0
    assert json.loads(capsys.readouterr().out)["rule_audit"] == "exact"

    plugin = json.loads(manifest.read_bytes())
    destinations = plugin["egress_allowlist"]
    for remove in range(len(destinations)):
        plugin["egress_allowlist"] = destinations[:remove] + destinations[remove + 1:]
        manifest.write_text(json.dumps(plugin), encoding="utf-8")
        assert cli_main(keyed) == 1
        if destinations[remove]["domain"] == public["domain"]:
            assert cli_main(cmd) == 1
    plugin["egress_allowlist"] = [*destinations, dict(destinations[0], domain="unused.example.org")]
    manifest.write_text(json.dumps(plugin), encoding="utf-8")
    assert cli_main(keyed) == 1
    assert cli_main(["sealed-pack", "verify", "--pack-dir", str(pack_dir), "--dek-env", "TEST_AUDIT_KEY"]) == 1
    assert "egress_allowlist" in capsys.readouterr().err

    sealed["id"] = "public_site"
    write_sealed_pack_to_dir([sealed], pack_dir, key, plugin_manifest_path=manifest)
    assert cli_main(keyed) == 1
    error = capsys.readouterr().err
    assert "colliding site id" in error
    assert key.hex() not in error and sealed["id"] not in error and sealed["domain"] not in error


def test_dek_decoding_supports_raw_hex_and_base64_and_never_echoes_material(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ephemeral_dek = generate_ephemeral_dek()
    assert decode_dek(ephemeral_dek) == ephemeral_dek
    assert decode_dek(ephemeral_dek.hex()) == ephemeral_dek
    assert decode_dek(base64.b64encode(ephemeral_dek).decode("ascii")) == ephemeral_dek

    raw_file = tmp_path / "ephemeral-dek.bin"
    raw_file.write_bytes(ephemeral_dek)
    assert load_dek(dek_file=raw_file) == ephemeral_dek

    hex_file = tmp_path / "ephemeral-dek.txt"
    hex_file.write_text(ephemeral_dek.hex() + "\n", encoding="utf-8")
    assert load_dek(dek_file=hex_file) == ephemeral_dek

    env_name = "TEST_EPHEMERAL_SEALED_DEK_B64"
    monkeypatch.setenv(env_name, base64.b64encode(ephemeral_dek).decode("ascii"))
    assert load_dek(dek_env=env_name) == ephemeral_dek

    # Invalid material error message must not echo supplied text
    sentinel = "not-a-valid-ephemeral-value-xyz"
    with pytest.raises(ValidationError) as exc_info:
        decode_dek(sentinel)
    assert sentinel not in str(exc_info.value)


def test_manifest_mount_backward_compat_and_fail_closed_validation(tmp_path: Path) -> None:
    ephemeral_dek = generate_ephemeral_dek()
    plugin_root = tmp_path / "pt-sites-pack"
    pack_dir = plugin_root / "pack"
    plugin_manifest_path = plugin_root / "landrive.plugin.json"

    public_sites = [_sample_site("pub-alpha", "pub-alpha.example.org")]
    pack_info = write_verified_pack(public_sites, pack_dir, profile="all")
    plugin_manifest_path.write_text(
        json.dumps(_sample_plugin_manifest(["pub-alpha.example.org"]), indent=2) + "\n",
        encoding="utf-8",
    )

    # Without sealed_pack, existing manifest validates identically
    catalog_bytes = pack_info.catalog_path.read_bytes()
    manifest_obj = json.loads(pack_info.manifest_path.read_text(encoding="utf-8"))
    assert "sealed_pack" not in manifest_obj
    validate_manifest(manifest_obj, catalog_bytes, json.loads(catalog_bytes.decode("utf-8")))

    # Mount sealed_pack on site-pack.manifest.json; overlapping public ID is skipped (public precedence)
    sealed_input = [
        _sample_site("pub-alpha", "dup-override.example.org"),
        _sample_site("priv-beta", "priv-beta.example.org", mirror="priv-beta-m.example.org"),
    ]
    res1 = write_sealed_pack_to_dir(
        sealed_input,
        pack_dir,
        ephemeral_dek,
        plugin_manifest_path=plugin_manifest_path,
    )
    assert res1.skipped_reencryption is False
    assert res1.skipped_public_duplicates == 1
    assert res1.site_count == 1
    sealed_bin_path = pack_dir / "sealed-rules.v1.bin"
    assert sealed_bin_path.is_file()
    first_bin_bytes = sealed_bin_path.read_bytes()

    # landrive.plugin.json manifest_version stays 1 and egress_allowlist now includes sealed primary + mirror domains
    pm_after = json.loads(plugin_manifest_path.read_text(encoding="utf-8"))
    validate_plugin_manifest(pm_after)
    assert pm_after["manifest_version"] == 1
    assert "sealed_pack" not in pm_after
    allowlisted_domains = {e["domain"] for e in pm_after["egress_allowlist"]}
    assert allowlisted_domains == {"pub-alpha.example.org", "priv-beta.example.org", "priv-beta-m.example.org"}

    # Re-running with unchanged sealed rules skips re-encryption and leaves sealed-rules.v1.bin byte-identical
    res2 = write_sealed_pack_to_dir(
        sealed_input,
        pack_dir,
        ephemeral_dek,
        plugin_manifest_path=plugin_manifest_path,
    )
    assert res2.skipped_reencryption is True
    assert sealed_bin_path.read_bytes() == first_bin_bytes

    # Validate in dir works BOTH without DEK (container + digest check) and with DEK (full decrypt check)
    mounted_manifest = json.loads(pack_info.manifest_path.read_text(encoding="utf-8"))
    summary_no_dek = validate_sealed_pack_in_dir(
        pack_dir,
        mounted_manifest["sealed_pack"],
        public_site_count=mounted_manifest["site_count"],
    )
    assert summary_no_dek["decrypted_verified"] is False
    assert summary_no_dek["site_count"] == 1

    summary_with_dek = validate_sealed_pack_in_dir(
        pack_dir,
        mounted_manifest["sealed_pack"],
        dek_bytes=ephemeral_dek,
        public_site_count=mounted_manifest["site_count"],
        plugin_manifest=pm_after,
    )
    assert summary_with_dek["decrypted_verified"] is True

    # Combined site count exceeding MAX_CATALOG_SITES fails closed
    bad_meta = dict(mounted_manifest["sealed_pack"])
    bad_meta["site_count"] = MAX_CATALOG_SITES
    with pytest.raises(ValidationError, match="MAX_CATALOG_SITES"):
        validate_sealed_pack_metadata(bad_meta, public_site_count=1, enforce_site_limit=True)

    # Path traversal in sealed_pack.file fails closed
    bad_file_meta = dict(mounted_manifest["sealed_pack"])
    bad_file_meta["file"] = "../escape.bin"
    with pytest.raises(ValidationError, match="sealed_pack.file"):
        validate_sealed_pack_metadata(bad_file_meta)

    # Tampering 1 byte of sealed-rules.v1.bin fails validation even without DEK
    sealed_bin_path.write_bytes(first_bin_bytes[:-1] + bytes([first_bin_bytes[-1] ^ 0xFF]))
    with pytest.raises(ValidationError, match="sha256 mismatch"):
        validate_sealed_pack_in_dir(pack_dir, mounted_manifest["sealed_pack"])


def test_cli_sealed_pack_subcommands_and_sync_upstream_default_unchanged(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ephemeral_dek = generate_ephemeral_dek()
    env_name = "TEST_CLI_EPHEMERAL_DEK_B64"
    monkeypatch.setenv(env_name, base64.b64encode(ephemeral_dek).decode("ascii"))

    jackett_dir = tmp_path / "jackett_defs"
    extra_dir = tmp_path / "extra_sites"
    sealed_src_dir = tmp_path / "sealed_src"
    plugin_root = tmp_path / "plugin"
    pack_dir = plugin_root / "pack"
    for d in (jackett_dir, extra_dir, sealed_src_dir, pack_dir):
        d.mkdir(parents=True, exist_ok=True)

    (jackett_dir / "pub1.yml").write_text(_cardigann_yaml("pub1", "pub1.example.org"), encoding="utf-8")
    (extra_dir / "extra1.yml").write_text(_cardigann_yaml("extra1", "extra1.example.org"), encoding="utf-8")
    (sealed_src_dir / "priv1.yml").write_text(_cardigann_yaml("priv1", "priv1.example.org"), encoding="utf-8")
    plugin_manifest_path = plugin_root / "landrive.plugin.json"
    plugin_manifest_path.write_text(
        json.dumps(_sample_plugin_manifest(["pub1.example.org"]), indent=2) + "\n",
        encoding="utf-8",
    )

    monkeypatch.setattr(
        "landrive_pt_sites.sync.fetch_jackett_upstream",
        lambda _cache_dir, ref=None: (jackett_dir, "abcdef1234567890"),
    )

    # 1) Default sync-upstream (without --sealed-source-dir) leaves behavior 100% unchanged: no sealed_pack
    rc = cli_main([
        "sync-upstream",
        "--cache-dir",
        str(tmp_path / "cache"),
        "--output-dir",
        str(pack_dir),
        "--extra-sites-dir",
        str(extra_dir),
        "--no-overrides",
    ])
    assert rc == 0
    capsys.readouterr()
    manifest_pub = json.loads((pack_dir / "site-pack.manifest.json").read_text(encoding="utf-8"))
    assert "sealed_pack" not in manifest_pub
    assert not (pack_dir / "sealed-rules.v1.bin").exists()

    # 2) CLI `sealed-pack build` mounts sealed_pack and updates egress_allowlist
    rc = cli_main([
        "sealed-pack",
        "build",
        "--source-dir",
        str(sealed_src_dir),
        "--pack-dir",
        str(pack_dir),
        "--dek-env",
        env_name,
    ])
    assert rc == 0
    build_out = json.loads(capsys.readouterr().out)
    assert build_out["skipped_reencryption"] is False
    assert build_out["site_count"] == 1
    first_bytes = (pack_dir / "sealed-rules.v1.bin").read_bytes()

    # 3) CLI `sealed-pack build` again with unchanged rules skips re-encryption
    rc = cli_main([
        "sealed-pack",
        "build",
        "--source-dir",
        str(sealed_src_dir),
        "--pack-dir",
        str(pack_dir),
        "--dek-env",
        env_name,
    ])
    assert rc == 0
    build_out_2 = json.loads(capsys.readouterr().out)
    assert build_out_2["skipped_reencryption"] is True
    assert (pack_dir / "sealed-rules.v1.bin").read_bytes() == first_bytes

    # 4) CLI `sealed-pack inspect` works without DEK
    rc = cli_main(["sealed-pack", "inspect", "--pack-dir", str(pack_dir)])
    assert rc == 0
    inspect_out = json.loads(capsys.readouterr().out)
    assert inspect_out["matches_manifest"] is True
    assert inspect_out["key_id"] == "k1"

    # 5) CLI `sealed-pack verify` works both without DEK and with DEK
    rc = cli_main(["sealed-pack", "verify", "--pack-dir", str(pack_dir)])
    assert rc == 0
    verify_no_dek = json.loads(capsys.readouterr().out)
    assert verify_no_dek["valid"] is True
    assert verify_no_dek["decrypted_verified"] is False

    rc = cli_main(["sealed-pack", "verify", "--pack-dir", str(pack_dir), "--dek-env", env_name])
    assert rc == 0
    verify_with_dek = json.loads(capsys.readouterr().out)
    assert verify_with_dek["valid"] is True
    assert verify_with_dek["decrypted_verified"] is True

    # 6) CLI `validate` validates both public pack and mounted sealed_pack
    rc = cli_main(["validate", "--pack-dir", str(pack_dir), "--dek-env", env_name])
    assert rc == 0
    validate_out = json.loads(capsys.readouterr().out)
    assert validate_out["valid"] is True
    assert validate_out["sealed_pack"]["decrypted_verified"] is True

    # 7) CLI `sealed-pack decrypt` writes verified JSON envelope
    decrypted_file = tmp_path / "decrypted.json"
    rc = cli_main([
        "sealed-pack",
        "decrypt",
        "--pack-dir",
        str(pack_dir),
        "--dek-env",
        env_name,
        "--output",
        str(decrypted_file),
    ])
    assert rc == 0
    capsys.readouterr()
    decrypted_doc = json.loads(decrypted_file.read_text(encoding="utf-8"))
    assert decrypted_doc["schema"] == SEALED_PACK_SCHEMA
    assert [s["id"] for s in decrypted_doc["sites"]] == ["priv1"]

    # 8) CLI `sync-upstream --sealed-source-dir` reuses unchanged sealed-rules.v1.bin
    rc = cli_main([
        "sync-upstream",
        "--cache-dir",
        str(tmp_path / "cache"),
        "--output-dir",
        str(pack_dir),
        "--extra-sites-dir",
        str(extra_dir),
        "--no-overrides",
        "--sealed-source-dir",
        str(sealed_src_dir),
        "--sealed-dek-env",
        env_name,
    ])
    assert rc == 0
    sync_out = json.loads(capsys.readouterr().out)
    assert sync_out["sealed_pack"]["skipped_reencryption"] is True
    assert (pack_dir / "sealed-rules.v1.bin").read_bytes() == first_bytes
