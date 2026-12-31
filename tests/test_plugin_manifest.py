"""LanDrive Plugin Manifest v1, repository index, SVG profile, bundled pack, and redline gate tests."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import sys
from urllib.parse import urlsplit
import xml.etree.ElementTree as ET

import jsonschema
import pytest

from landrive_pt_sites.cardigann import convert_cardigann_site
from landrive_pt_sites.cli import build_parser
from landrive_pt_sites.models import (
    ALLOWED_PROTOCOLS,
    MAX_CATALOG_SITES,
    MAX_DECLARATIVE_PACK_BYTES,
    MAX_NATIVE_EGRESS_ALLOWLIST_ENTRIES,
    MAX_SITE_PACK_BYTES,
    PLUGIN_MANIFEST_VERSION,
    ValidationError,
    validate_manifest,
    validate_native_config_contributions,
    validate_native_schema_subset,
    validate_plugin_manifest,
    validate_site_definition,
)
from landrive_pt_sites.overrides import load_site_overrides
from landrive_pt_sites.security import (
    normalize_public_domain,
    safe_load_yaml,
    scan_output_redlines,
    scan_repository_redlines,
)
from landrive_pt_sites.sync import DECLARATIVE_PACK_MAX_BYTES, sync_jackett_upstream

REPO_ROOT = Path(__file__).resolve().parent.parent
PLUGIN_DIR = REPO_ROOT / "plugins" / "pt-sites-pack"
NATIVE_PLUGIN_DIR = REPO_ROOT / "plugins" / "pt-api-adapters"
NATIVE_EXT_PLUGIN_DIR = REPO_ROOT / "plugins" / "pt-api-adapters-ext"

# Allowed SVG elements per LanDrive svg-icon-profile-v1.json
SVG_ALLOWED_TAGS = frozenset({
    "svg",
    "g",
    "path",
    "rect",
    "circle",
    "ellipse",
    "line",
    "polyline",
    "polygon",
    "title",
    "desc",
    "defs",
    "linearGradient",
    "radialGradient",
    "stop",
})


def test_repository_index_matches_plugin_manifest() -> None:
    repo_index = json.loads((REPO_ROOT / "landrive.repository.json").read_text(encoding="utf-8"))
    assert repo_index["repository_version"] == 1
    assert len(repo_index["plugins"]) == 3
    by_id = {entry["plugin_id"]: entry for entry in repo_index["plugins"]}
    assert set(by_id.keys()) == {
        "org.exlany.pt-sites-pack",
        "org.exlany.pt-api-adapters",
        "org.exlany.pt-api-adapters-ext",
    }

    for plugin_id, entry in by_id.items():
        plugin_dir = REPO_ROOT / entry["path"]
        assert plugin_dir.is_dir()
        for required_doc in ("landrive.plugin.json", "README.md", "BUILD.md", "LICENSE"):
            assert (plugin_dir / required_doc).is_file(), f"missing {required_doc} in {plugin_id}"

        manifest = json.loads((plugin_dir / "landrive.plugin.json").read_text(encoding="utf-8"))
        assert manifest["manifest_version"] == PLUGIN_MANIFEST_VERSION == 1
        validate_plugin_manifest(manifest)
        assert manifest["plugin_id"] == plugin_id
        assert manifest["host_api_major"] == 1
        assert any(p["id"] == "media.subscription-backend@1" for p in manifest["provides"])
        assert (plugin_dir / manifest["metadata"]["icon"]["path"]).is_file()
        assert (plugin_dir / manifest["config_schema"]).is_file()
        for prov in manifest["provides"]:
            assert (plugin_dir / prov["input_schema"]).is_file()
            assert (plugin_dir / prov["output_schema"]).is_file()
        assert len(manifest["egress_allowlist"]) > 0
        for egress in manifest["egress_allowlist"]:
            assert egress["port"] == 443
            assert egress["purpose"] == "search_and_fetch"
            assert "." in egress["domain"]

        if plugin_id == "org.exlany.pt-sites-pack":
            assert manifest["runtime"] == {
                "kind": "declarative-pack",
                "engine": "media-rule-engine@1",
                "pack_kind": "pt-resource-pack@1",
                "entry": "pack/site-pack.v1.json",
            }
            assert manifest["requires"] == []
            assert manifest["resources"]["max_pack_bytes"] <= DECLARATIVE_PACK_MAX_BYTES
            assert (plugin_dir / manifest["runtime"]["entry"]).is_file()
        else:
            assert manifest["runtime"]["kind"] == "managed-native-process"
            assert manifest["runtime"]["protocol"] == "stdio-framed-jsonrpc-v1"
            assert len(manifest["egress_allowlist"]) <= MAX_NATIVE_EGRESS_ALLOWLIST_ENTRIES
            assert manifest["sealed_state"]["max_keys"] <= 16
            contrib_bytes = len(
                json.dumps(manifest["contributions"], ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            )
            assert contrib_bytes <= 1024

            # Verify all 3 JSON schemas strictly pass LanDrive host validate_schema_subset + UI checks.
            cfg_schema = json.loads((plugin_dir / manifest["config_schema"]).read_text(encoding="utf-8"))
            validate_native_schema_subset(cfg_schema)
            validate_native_config_contributions(manifest["contributions"], cfg_schema)
            for prov in manifest["provides"]:
                in_schema = json.loads((plugin_dir / prov["input_schema"]).read_text(encoding="utf-8"))
                out_schema = json.loads((plugin_dir / prov["output_schema"]).read_text(encoding="utf-8"))
                validate_native_schema_subset(in_schema)
                validate_native_schema_subset(out_schema)


def test_native_plugin_schemas_validate_all_runtime_operations_and_reject_oversized_egress() -> None:
    # 9 egress entries must be rejected for managed-native-process (host limit = 8).
    manifest = json.loads((NATIVE_PLUGIN_DIR / "landrive.plugin.json").read_text(encoding="utf-8"))
    too_many = dict(manifest)
    too_many["egress_allowlist"] = [
        {"domain": f"site{i}.example.org", "port": 443, "purpose": "search_and_fetch"}
        for i in range(9)
    ]
    with pytest.raises(ValidationError, match="egress_allowlist exceeds limit 8"):
        validate_plugin_manifest(too_many)

    # Verify SearchQuery, HealthCheck, ListAdapters, and ordinary config validate against schemas.
    for plugin_dir, sample_site in (
        (NATIVE_PLUGIN_DIR, "mteam"),
        (NATIVE_EXT_PLUGIN_DIR, "milkie"),
    ):
        cfg_schema = json.loads((plugin_dir / "schemas" / "config.schema.json").read_text(encoding="utf-8"))
        in_schema = json.loads(
            (plugin_dir / "schemas" / "subscription-backend.input.schema.json").read_text(encoding="utf-8")
        )
        out_schema = json.loads(
            (plugin_dir / "schemas" / "subscription-backend.output.schema.json").read_text(encoding="utf-8")
        )

        jsonschema.validate({"enabled_site_ids": [sample_site], "min_interval_ms": 1000, "prefer_freeleech": True}, cfg_schema)
        jsonschema.validate({}, in_schema)
        jsonschema.validate({"site_id": sample_site, "keyword": "Example", "page": 1, "limit": 20}, in_schema)
        jsonschema.validate(
            {
                "site_id": sample_site,
                "protocol_family": "mteam_v2",
                "total": 1,
                "items": [
                    {
                        "site_id": sample_site,
                        "torrent_id": "101",
                        "title": "Sample.2160p",
                        "size_bytes": 1024,
                        "seeders": 10,
                        "leechers": 2,
                        "download_percent": 0,
                        "upload_percent": 200,
                        "download_factor": 0.0,
                        "upload_factor": 2.0,
                        "hit_and_run": False,
                        "imdb_id": "tt1234567",
                        "tmdb_id": "603",
                    }
                ],
            },
            out_schema,
        )
        jsonschema.validate(
            {
                "status": "ready",
                "plugin_id": "org.exlany.pt-api-adapters",
                "plugin_version": "0.1.0",
                "protocol": "stdio-framed-jsonrpc-v1",
                "capabilities": ["media.subscription-backend@1"],
                "supported_site_count": 15,
                "configured_site_count": 1,
                "supported_sites": [
                    {
                        "site_id": sample_site,
                        "display_name": "Sample",
                        "protocol_family": "mteam_v2",
                        "primary_host": "api.m-team.cc",
                        "credential_slot": f"pt.{sample_site}.credentials",
                        "configured": True,
                    }
                ],
                "egress_proxy_mode": "direct",
                "pacing_min_interval_ms": 1000,
            },
            out_schema,
        )
        jsonschema.validate(
            {
                "count": 1,
                "adapters": [
                    {
                        "site_id": sample_site,
                        "display_name": "Sample",
                        "protocol_family": "mteam_v2",
                        "api_host": "api.m-team.cc",
                        "web_host": "kp.m-team.cc",
                        "allowed_hosts": ["api.m-team.cc", "kp.m-team.cc"],
                        "credential_slot": f"pt.{sample_site}.credentials",
                        "min_interval_ms": 1500,
                    }
                ],
            },
            out_schema,
        )


def test_stamp_native_targets_script_stamps_and_verifies_multiplatform_digests(tmp_path: Path) -> None:
    script = REPO_ROOT / "scripts" / "stamp_native_targets.py"
    manifest_copy = tmp_path / "landrive.plugin.json"
    manifest_copy.write_text((NATIVE_PLUGIN_DIR / "landrive.plugin.json").read_text(encoding="utf-8"), encoding="utf-8")

    bins: list[tuple[str, str, Path]] = []
    for target_os, target_arch, name, payload in (
        ("linux", "x86_64", "bin-linux", b"ELF-mock-linux-binary-" + b"x" * 2048),
        ("windows", "x86_64", "bin-win.exe", b"MZ-mock-windows-binary-" + b"y" * 2048),
        ("macos", "aarch64", "bin-mac-arm", b"MACHO-mock-arm64-binary-" + b"z" * 2048),
        ("macos", "x86_64", "bin-mac-x64", b"MACHO-mock-x86_64-binary-" + b"w" * 2048),
    ):
        p = tmp_path / name
        p.write_bytes(payload)
        bins.append((target_os, target_arch, p))

    cmd = [sys.executable, str(script), "--manifest", str(manifest_copy), "--stamp", "--verify"]
    for target_os, target_arch, p in bins:
        cmd.extend(["--target", f"{target_os}:{target_arch}:{p}"])
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    assert res.returncode == 0, res.stderr

    stamped = json.loads(manifest_copy.read_text(encoding="utf-8"))
    validate_plugin_manifest(stamped)
    assert len(stamped["runtime"]["targets"]) == 4
    by_os = {(t["os"], t["arch"]): t for t in stamped["runtime"]["targets"]}
    for target_os, target_arch, p in bins:
        data = p.read_bytes()
        assert by_os[(target_os, target_arch)]["sha256"] == hashlib.sha256(data).hexdigest()
        assert by_os[(target_os, target_arch)]["byte_length"] == len(data)

    # Tampering a binary causes --verify to fail closed.
    bins[0][2].write_bytes(b"tampered-binary-content" + b"0" * 2048)
    bad = subprocess.run(
        [
            sys.executable,
            str(script),
            "--manifest",
            str(manifest_copy),
            "--target",
            f"linux:x86_64:{bins[0][2]}",
            "--verify",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad.returncode != 0


def test_svg_icon_conforms_to_static_profile() -> None:
    for svg_path in (
        PLUGIN_DIR / "assets" / "icon.svg",
        NATIVE_PLUGIN_DIR / "assets" / "icon.svg",
        NATIVE_EXT_PLUGIN_DIR / "assets" / "icon.svg",
    ):
        raw = svg_path.read_text(encoding="utf-8")
        assert len(raw.encode("utf-8")) <= 32768
        assert "<!DOCTYPE" not in raw
        assert "<script" not in raw.lower()
        assert "xlink" not in raw.lower()
        root = ET.fromstring(raw)
        assert root.tag == "{http://www.w3.org/2000/svg}svg"
        for elem in root.iter():
            local_name = elem.tag.split("}", 1)[-1]
            assert local_name in SVG_ALLOWED_TAGS, f"disallowed SVG element: {local_name}"
            for attr in elem.attrib:
                assert not attr.lower().startswith("on"), f"event handler forbidden: {attr}"
                assert attr != "style", "inline style attribute forbidden"


def test_plugin_manifest_rejects_non_v1_manifest_version() -> None:
    manifest = json.loads((PLUGIN_DIR / "landrive.plugin.json").read_text(encoding="utf-8"))
    for bad_version in (2, 0, "1", True, None):
        bad = dict(manifest)
        bad["manifest_version"] = bad_version
        with pytest.raises(ValidationError):
            validate_plugin_manifest(bad)


def test_bundled_declarative_pack_validates_and_fits_size_budget() -> None:
    pack_dir = PLUGIN_DIR / "pack"
    plugin_manifest = json.loads((PLUGIN_DIR / "landrive.plugin.json").read_text(encoding="utf-8"))
    catalog_bytes = (pack_dir / "site-pack.v1.json").read_bytes()
    manifest_bytes = (pack_dir / "site-pack.manifest.json").read_bytes()
    catalog = json.loads(catalog_bytes.decode("utf-8"))
    manifest = json.loads(manifest_bytes.decode("utf-8"))

    assert MAX_CATALOG_SITES == 1024
    assert MAX_SITE_PACK_BYTES == 4 * 1024 * 1024
    assert MAX_DECLARATIVE_PACK_BYTES == 4 * 1024 * 1024
    assert build_parser().parse_args(["sync-upstream"]).profile == "all"

    validate_manifest(manifest, catalog_bytes, catalog, allow_test_invalid=False, enforce_site_limit=True)
    assert manifest["site_count"] == len(catalog["sites"])
    assert manifest["pack_revision"].endswith("-all")
    assert 500 <= manifest["site_count"] <= MAX_CATALOG_SITES
    assert len(catalog_bytes) <= plugin_manifest["resources"]["max_pack_bytes"] <= DECLARATIVE_PACK_MAX_BYTES
    assert scan_output_redlines(catalog_bytes.decode("utf-8"), parsed_obj=catalog) == []
    assert scan_output_redlines(manifest_bytes.decode("utf-8"), parsed_obj=manifest) == []
    # Every bundled site protocol must match canonical Rust SiteProtocolKind serde snake_case wire names
    assert "rest_apikey_v1" not in catalog_bytes.decode("utf-8")
    assert "peergo_v1" not in catalog_bytes.decode("utf-8")
    for site in catalog["sites"]:
        assert site.get("protocol", "declarative_html") in ALLOWED_PROTOCOLS


def test_plugin_egress_allowlist_covers_bundled_pack_primary_and_mirror_domains() -> None:
    plugin_manifest = json.loads((PLUGIN_DIR / "landrive.plugin.json").read_text(encoding="utf-8"))
    catalog = json.loads((PLUGIN_DIR / "pack" / "site-pack.v1.json").read_text(encoding="utf-8"))
    allowlisted = {
        normalize_public_domain(entry["domain"], allow_test_invalid=False)
        for entry in plugin_manifest["egress_allowlist"]
    }
    catalog_domains: set[str] = set()
    for site in catalog["sites"]:
        catalog_domains.add(normalize_public_domain(site["domain"], allow_test_invalid=False))
        for mirror in site.get("ext_domains") or []:
            catalog_domains.add(normalize_public_domain(mirror, allow_test_invalid=False))
    missing = sorted(catalog_domains - allowlisted)
    assert missing == [], f"egress_allowlist missing bundled primary/mirror domains: {missing}"


def test_bundled_pack_has_zero_go_template_leaks_and_valid_search_area() -> None:
    catalog_text = (PLUGIN_DIR / "pack" / "site-pack.v1.json").read_text(encoding="utf-8")
    catalog = json.loads(catalog_text)
    assert "weserv.nl" not in catalog_text.lower()

    def _walk_strings(obj: object) -> list[str]:
        if isinstance(obj, str):
            return [obj]
        if isinstance(obj, list):
            out: list[str] = []
            for item in obj:
                out.extend(_walk_strings(item))
            return out
        if isinstance(obj, dict):
            out = []
            for k, v in obj.items():
                if isinstance(k, str):
                    out.append(k)
                out.extend(_walk_strings(v))
            return out
        return []

    for val in _walk_strings(catalog):
        assert "{{" not in val and "}}" not in val, f"unexpanded Go template leaked into catalog: {val!r}"

    for site in catalog["sites"]:
        params = (site.get("search") or {}).get("params") or {}
        if "search_area" in params:
            assert params["search_area"] != "{keyword}", f"site {site['id']} has invalid search_area={{keyword}}"
        for k, v in params.items():
            if "imdb" in k.lower():
                assert v != "{keyword}", f"site {site['id']} has dedicated imdb param {k}={{keyword}}"


def test_repository_overrides_table_is_minimal_and_valid() -> None:
    overrides_path = REPO_ROOT / "overrides" / "site-overrides.yml"
    assert overrides_path.is_file()
    overrides = load_site_overrides(overrides_path)
    assert "hdsky" in overrides
    assert len(overrides) <= 16


def test_extra_sites_overlay_yamls_conform_to_jackett_schema_and_pack() -> None:
    extra_dir = REPO_ROOT / "extra-sites"
    assert extra_dir.is_dir()
    yaml_files = sorted(extra_dir.glob("*.yml"))
    if not yaml_files:
        # Extracted private-site rules are delivered through the sealed private pack, not plaintext overlay.
        return

    schema = json.loads((REPO_ROOT / "tests" / "fixtures" / "jackett" / "schema.json").read_text(encoding="utf-8"))
    validator = jsonschema.Draft201909Validator(schema)

    catalog = json.loads((PLUGIN_DIR / "pack" / "site-pack.v1.json").read_text(encoding="utf-8"))
    catalog_ids = {site["id"] for site in catalog["sites"]}
    assert len(catalog_ids) == len(catalog["sites"])

    seen_ids: set[str] = set()
    for yml_path in yaml_files:
        text = yml_path.read_text(encoding="utf-8")
        doc = safe_load_yaml(text)
        errors = sorted(validator.iter_errors(doc), key=lambda e: list(e.path))
        assert errors == [], f"schema.json error in {yml_path.name}: {[(list(e.path), e.message) for e in errors[:5]]}"
        assert scan_output_redlines(text, parsed_obj=doc) == [], f"redline hit in {yml_path.name}"

        conv = convert_cardigann_site(doc, source_file=f"extra-sites/{yml_path.name}")
        assert conv.site is not None, f"extra-site {yml_path.name} failed conversion: {conv.reason}"
        validate_site_definition(conv.site)
        assert conv.site_id not in seen_ids, f"duplicate extra-site id: {conv.site_id}"
        seen_ids.add(conv.site_id)
        assert conv.site_id in catalog_ids, f"extra-site {conv.site_id} missing from bundled site-pack.v1.json"

    assert "rousi" not in seen_ids


def test_sync_jackett_upstream_merges_extra_sites_overlay_with_zero_duplicates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    jackett_dir = tmp_path / "jackett_defs"
    extra_dir = tmp_path / "extra_sites"
    jackett_dir.mkdir()
    extra_dir.mkdir()

    def _site_yaml(site_id: str, domain: str) -> str:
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
            "      selector: a.title\n"
        )

    (jackett_dir / "alpha.yml").write_text(_site_yaml("alpha", "alpha.example.org"), encoding="utf-8")
    (extra_dir / "beta.yml").write_text(_site_yaml("beta", "beta.example.org"), encoding="utf-8")
    # Overlapping ID with upstream must be skipped cleanly (zero duplicate IDs; extra-sites untouched on disk)
    (extra_dir / "alpha.yml").write_text(_site_yaml("alpha", "alpha-dup.example.org"), encoding="utf-8")

    monkeypatch.setattr(
        "landrive_pt_sites.sync.fetch_jackett_upstream",
        lambda _cache_dir, ref=None: (jackett_dir, "deadbeef1234567890"),
    )

    results, meta = sync_jackett_upstream(tmp_path / "cache", extra_sites_dir=extra_dir)
    valid_ids = [r.site_id for r in results if r.site is not None]
    assert sorted(valid_ids) == ["alpha", "beta"]
    assert len(valid_ids) == len(set(valid_ids))
    assert meta["jackett_passed_total"] == 1
    assert meta["extra_sites_total"] == 2
    assert meta["extra_sites_passed"] == 1
    assert meta["extra_sites_skipped_duplicates"] == ["alpha"]
    # extra-sites files remain untouched on disk
    assert (extra_dir / "beta.yml").is_file()
    assert (extra_dir / "alpha.yml").is_file()

    # Duplicate site ID inside extra-sites itself must fail closed
    dup_dir = tmp_path / "dup_extra"
    dup_dir.mkdir()
    (dup_dir / "one.yml").write_text(_site_yaml("gamma", "gamma1.example.org"), encoding="utf-8")
    (dup_dir / "two.yml").write_text(_site_yaml("gamma", "gamma2.example.org"), encoding="utf-8")
    with pytest.raises(ValidationError, match="duplicate site id 'gamma'"):
        sync_jackett_upstream(tmp_path / "cache", extra_sites_dir=dup_dir)


def test_repository_passes_zero_external_brand_and_secret_redline_gate() -> None:
    violations = scan_repository_redlines(REPO_ROOT, check_git_commits=True)
    assert violations == [], f"repository redline violations detected: {violations}"
