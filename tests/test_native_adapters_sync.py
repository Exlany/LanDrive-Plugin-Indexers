"""Tests for declarative sites.v1.json validation, manifest egress sync, and drift detection."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

from landrive_pt_sites.models import ValidationError, validate_plugin_manifest
from landrive_pt_sites.native_adapters import (
    CORE_PLUGIN_ID,
    EXT_PLUGIN_ID,
    derive_package_egress_allowlist,
    derive_package_site_ids,
    load_and_validate_sites_catalog,
    validate_sites_catalog,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
SITES_PATH = REPO_ROOT / "plugins" / "pt-api-adapters" / "sites.v1.json"
SITES_SCHEMA_PATH = REPO_ROOT / "plugins" / "pt-api-adapters" / "schemas" / "sites.v1.schema.json"
SYNC_SCRIPT = REPO_ROOT / "scripts" / "sync_native_adapters.py"
STAMP_SCRIPT = REPO_ROOT / "scripts" / "stamp_native_targets.py"


def test_sites_v1_catalog_validates_all_15_sites_and_package_caps() -> None:
    catalog = load_and_validate_sites_catalog(SITES_PATH, schema_path=SITES_SCHEMA_PATH)
    assert catalog["schema_version"] == 1
    assert catalog["catalog_kind"] == "pt-api-adapters-sites@1"
    assert len(catalog["sites"]) == 15

    core_ids = derive_package_site_ids(catalog, CORE_PLUGIN_ID)
    ext_ids = derive_package_site_ids(catalog, EXT_PLUGIN_ID)
    assert len(core_ids) == 8
    assert len(ext_ids) == 7
    assert set(core_ids).isdisjoint(set(ext_ids))

    core_egress = derive_package_egress_allowlist(catalog, CORE_PLUGIN_ID)
    ext_egress = derive_package_egress_allowlist(catalog, EXT_PLUGIN_ID)
    assert len(core_egress) == 8
    assert len(ext_egress) == 7


def test_sites_v1_validation_rejects_cap_overflow_and_unsafe_fields() -> None:
    base = load_and_validate_sites_catalog(SITES_PATH, schema_path=SITES_SCHEMA_PATH)

    # 1. Package egress host cap overflow (> 8 hosts in core package).
    overflow = copy.deepcopy(base)
    overflow["sites"][0]["package_id"] = CORE_PLUGIN_ID
    with pytest.raises(ValidationError, match="exceeding host cap 8"):
        validate_sites_catalog(overflow, schema_path=SITES_SCHEMA_PATH)

    # 2. Credential header forbidden in static headers.
    secret_hdr = copy.deepcopy(base)
    secret_hdr["sites"][0]["headers"]["Cookie"] = "sid=demo"
    with pytest.raises(ValidationError, match="forbidden in static headers"):
        validate_sites_catalog(secret_hdr, schema_path=SITES_SCHEMA_PATH)

    # 3. Non-HTTPS origin rejected.
    non_https = copy.deepcopy(base)
    non_https["sites"][0]["api_base_url"] = "http://colapt.org"
    with pytest.raises(ValidationError):
        validate_sites_catalog(non_https, schema_path=SITES_SCHEMA_PATH)

    # 4. Private/local domain rejected.
    private_domain = copy.deepcopy(base)
    private_domain["sites"][0]["alternate_domains"] = ["tracker.local"]
    with pytest.raises(ValidationError):
        validate_sites_catalog(private_domain, schema_path=SITES_SCHEMA_PATH)


def test_sync_native_adapters_cli_passes_on_repository_with_zero_drift() -> None:
    res = subprocess.run(
        [sys.executable, str(SYNC_SCRIPT), "--check"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr


def test_sync_native_adapters_detects_drift_repairs_manifests_and_stamps_sha256(tmp_path: Path) -> None:
    core_dir = tmp_path / "pt-api-adapters"
    ext_dir = tmp_path / "pt-api-adapters-ext"
    shutil.copytree(REPO_ROOT / "plugins" / "pt-api-adapters", core_dir)
    shutil.copytree(REPO_ROOT / "plugins" / "pt-api-adapters-ext", ext_dir)

    # Introduce allowlist drift and schema enum drift.
    core_manifest_path = core_dir / "landrive.plugin.json"
    core_manifest = json.loads(core_manifest_path.read_text(encoding="utf-8"))
    core_manifest["egress_allowlist"].pop()
    core_manifest_path.write_text(json.dumps(core_manifest, indent=2) + "\n", encoding="utf-8")

    cfg_schema_path = ext_dir / "schemas" / "config.schema.json"
    cfg_schema = json.loads(cfg_schema_path.read_text(encoding="utf-8"))
    cfg_schema["properties"]["enabled_site_ids"]["items"]["enum"].pop()
    cfg_schema_path.write_text(json.dumps(cfg_schema, indent=2) + "\n", encoding="utf-8")

    # --check must fail closed on drift.
    drifted = subprocess.run(
        [
            sys.executable,
            str(SYNC_SCRIPT),
            "--sites",
            str(core_dir / "sites.v1.json"),
            "--schema",
            str(core_dir / "schemas" / "sites.v1.schema.json"),
            "--core-dir",
            str(core_dir),
            "--ext-dir",
            str(ext_dir),
            "--check",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert drifted.returncode != 0
    assert "egress_allowlist drifted" in drifted.stderr
    assert "enabled_site_ids enum drifted" in drifted.stderr

    # --sync --check repairs drift and stamps target binary SHA-256 digests.
    fake_bin = tmp_path / "landrive-plugin-pt-api-adapters"
    fake_bin.write_bytes(b"ELF-mock-native-adapter-binary-" + b"a" * 1024)

    synced = subprocess.run(
        [
            sys.executable,
            str(SYNC_SCRIPT),
            "--sites",
            str(core_dir / "sites.v1.json"),
            "--schema",
            str(core_dir / "schemas" / "sites.v1.schema.json"),
            "--core-dir",
            str(core_dir),
            "--ext-dir",
            str(ext_dir),
            "--target",
            f"linux:x86_64:{fake_bin}",
            "--sync",
            "--check",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert synced.returncode == 0, synced.stderr

    repaired_core = json.loads(core_manifest_path.read_text(encoding="utf-8"))
    validate_plugin_manifest(repaired_core)
    assert repaired_core["manifest_version"] == 1
    assert len(repaired_core["egress_allowlist"]) == 8
    assert repaired_core["runtime"]["targets"][0]["sha256"] == hashlib.sha256(fake_bin.read_bytes()).hexdigest()

    # Stdlib-only stamp_native_targets.py also verifies egress parity and rejects drift.
    stamp_ok = subprocess.run(
        [
            sys.executable,
            str(STAMP_SCRIPT),
            "--manifest",
            str(core_manifest_path),
            "--manifest",
            str(ext_dir / "landrive.plugin.json"),
            "--sites",
            str(core_dir / "sites.v1.json"),
            "--target",
            f"linux:x86_64:{fake_bin}",
            "--verify-egress",
            "--verify",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert stamp_ok.returncode == 0, stamp_ok.stderr

    repaired_core["egress_allowlist"].pop()
    core_manifest_path.write_text(json.dumps(repaired_core, indent=2) + "\n", encoding="utf-8")
    stamp_drift = subprocess.run(
        [
            sys.executable,
            str(STAMP_SCRIPT),
            "--manifest",
            str(core_manifest_path),
            "--sites",
            str(core_dir / "sites.v1.json"),
            "--verify-egress",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert stamp_drift.returncode != 0


def test_stamp_and_sync_fail_closed_on_missing_target_duplicates_and_sha256_drift(
    tmp_path: Path,
) -> None:
    core_dir = tmp_path / "pt-api-adapters"
    ext_dir = tmp_path / "pt-api-adapters-ext"
    shutil.copytree(REPO_ROOT / "plugins" / "pt-api-adapters", core_dir)
    shutil.copytree(REPO_ROOT / "plugins" / "pt-api-adapters-ext", ext_dir)

    core_manifest_path = core_dir / "landrive.plugin.json"
    ext_manifest_path = ext_dir / "landrive.plugin.json"
    sites_path = core_dir / "sites.v1.json"
    schema_path = core_dir / "schemas" / "sites.v1.schema.json"

    fake_bin = tmp_path / "landrive-plugin-pt-api-adapters"
    original_bytes = b"ELF-mock-native-adapter-binary-" + b"a" * 2048
    fake_bin.write_bytes(original_bytes)

    # 1. stamp_native_targets.py --verify without --target must fail closed (never silent pass).
    no_target = subprocess.run(
        [
            sys.executable,
            str(STAMP_SCRIPT),
            "--manifest",
            str(core_manifest_path),
            "--verify",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert no_target.returncode != 0
    assert "--target is required" in no_target.stderr

    # 2. Stamp matching binary first.
    stamped = subprocess.run(
        [
            sys.executable,
            str(SYNC_SCRIPT),
            "--sites",
            str(sites_path),
            "--schema",
            str(schema_path),
            "--core-dir",
            str(core_dir),
            "--ext-dir",
            str(ext_dir),
            "--target",
            f"linux:x86_64:{fake_bin}",
            "--sync",
            "--check",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert stamped.returncode == 0, stamped.stderr

    # 3. Negative SHA-256 drift test (same byte_length, different content).
    tampered_same_len = b"ELF-mock-native-adapter-binary-" + b"b" * 2048
    assert len(tampered_same_len) == len(original_bytes)
    fake_bin.write_bytes(tampered_same_len)

    sync_sha_drift = subprocess.run(
        [
            sys.executable,
            str(SYNC_SCRIPT),
            "--sites",
            str(sites_path),
            "--schema",
            str(schema_path),
            "--core-dir",
            str(core_dir),
            "--ext-dir",
            str(ext_dir),
            "--target",
            f"linux:x86_64:{fake_bin}",
            "--check",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert sync_sha_drift.returncode != 0
    assert "sha256 mismatch" in sync_sha_drift.stderr

    stamp_sha_drift = subprocess.run(
        [
            sys.executable,
            str(STAMP_SCRIPT),
            "--manifest",
            str(core_manifest_path),
            "--target",
            f"linux:x86_64:{fake_bin}",
            "--verify",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert stamp_sha_drift.returncode != 0
    assert "sha256 mismatch" in stamp_sha_drift.stderr

    # 4. Negative byte_length drift test (different length).
    fake_bin.write_bytes(original_bytes + b"extra")
    sync_len_drift = subprocess.run(
        [
            sys.executable,
            str(SYNC_SCRIPT),
            "--sites",
            str(sites_path),
            "--schema",
            str(schema_path),
            "--core-dir",
            str(core_dir),
            "--ext-dir",
            str(ext_dir),
            "--target",
            f"linux:x86_64:{fake_bin}",
            "--check",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert sync_len_drift.returncode != 0
    assert "byte_length mismatch" in sync_len_drift.stderr

    stamp_len_drift = subprocess.run(
        [
            sys.executable,
            str(STAMP_SCRIPT),
            "--manifest",
            str(core_manifest_path),
            "--target",
            f"linux:x86_64:{fake_bin}",
            "--verify",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert stamp_len_drift.returncode != 0
    assert "byte_length mismatch" in stamp_len_drift.stderr

    # Restore original binary bytes for duplicate-target tests.
    fake_bin.write_bytes(original_bytes)

    # 5. Duplicate --target CLI specs fail closed.
    dup_cli = subprocess.run(
        [
            sys.executable,
            str(STAMP_SCRIPT),
            "--manifest",
            str(core_manifest_path),
            "--target",
            f"linux:x86_64:{fake_bin}",
            "--target",
            f"linux:x86_64:{fake_bin}",
            "--verify",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert dup_cli.returncode != 0
    assert "duplicate --target" in dup_cli.stderr

    # 6. Duplicate (os, arch) target entries in manifest fail closed instead of shadowing.
    manifest_doc = json.loads(core_manifest_path.read_text(encoding="utf-8"))
    bad_target = copy.deepcopy(manifest_doc["runtime"]["targets"][0])
    bad_target["sha256"] = "01" * 32
    manifest_doc["runtime"]["targets"].insert(0, bad_target)
    with pytest.raises(ValidationError, match="duplicate runtime.targets platform"):
        validate_plugin_manifest(manifest_doc)

    core_manifest_path.write_text(json.dumps(manifest_doc, indent=2) + "\n", encoding="utf-8")
    sync_dup = subprocess.run(
        [
            sys.executable,
            str(SYNC_SCRIPT),
            "--sites",
            str(sites_path),
            "--schema",
            str(schema_path),
            "--core-dir",
            str(core_dir),
            "--ext-dir",
            str(ext_dir),
            "--target",
            f"linux:x86_64:{fake_bin}",
            "--check",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert sync_dup.returncode != 0
    assert "duplicate" in sync_dup.stderr

    stamp_dup = subprocess.run(
        [
            sys.executable,
            str(STAMP_SCRIPT),
            "--manifest",
            str(core_manifest_path),
            "--manifest",
            str(ext_manifest_path),
            "--target",
            f"linux:x86_64:{fake_bin}",
            "--verify",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert stamp_dup.returncode != 0
    assert "duplicate target" in stamp_dup.stderr
