"""CLI entrypoints for LanDrive PT Sites plugin sync, conversion, validation, and redline gating."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

from landrive_pt_sites.artifacts import parse_json_object, read_bounded
from landrive_pt_sites.audit import audit_rules
from landrive_pt_sites.models import (
    DEFAULT_SEALED_KEY_ID,
    MAX_CATALOG_SITES,
    MAX_SEALED_PACK_BYTES,
    MAX_SITE_PACK_BYTES,
    SCHEMA_VERSION,
    SEALED_PACK_DEFAULT_MANIFEST_FILE,
    ValidationError,
    validate_manifest,
    validate_plugin_manifest,
    validate_sealed_pack_metadata,
)
from landrive_pt_sites.overrides import resolve_default_overrides_path
from landrive_pt_sites.sealed_pack import (
    build_sealed_pack,
    decrypt_sealed_pack,
    inspect_sealed_metadata,
    load_dek,
    resolve_sealed_pack_path,
    validate_sealed_pack_in_dir,
    write_sealed_pack_to_dir,
)
from landrive_pt_sites.sealed_sync import (
    check_repo_sealed_sync_changed_paths,
    sync_private_source_to_sealed_pack,
)
from landrive_pt_sites.security import scan_output_redlines, scan_repository_redlines
from landrive_pt_sites.sync import (
    _atomic_write_bytes,
    cross_reference_external_site_index,
    export_compat_directory_to_cardigann,
    load_and_convert_directory,
    resolve_default_extra_sites_dir,
    summarize_results,
    sync_jackett_upstream,
    sync_plugin_manifest_egress_allowlist,
    write_verified_pack,
)


def _select_profile_sites(
    valid_results: list[Any],
    profile: str,
) -> list[dict[str, Any]]:
    if profile == "zh-pt":
        return [
            r.site
            for r in valid_results
            if r.site is not None and r.language.lower().startswith("zh")
        ]
    if profile == "private-pt":
        return [
            r.site
            for r in valid_results
            if r.site is not None and r.access_type in ("private", "semi-private")
        ]
    if profile == "public-bt":
        return [
            r.site
            for r in valid_results
            if r.site is not None and r.access_type == "public"
        ]
    if profile == "all":
        return [r.site for r in valid_results if r.site is not None]
    raise ValueError(f"unknown profile '{profile}'")


def cmd_convert(args: argparse.Namespace) -> int:
    if args.target == "cardigann":
        exported = export_compat_directory_to_cardigann(
            args.source_dir,
            args.output_dir,
            allow_test_invalid=args.allow_test_invalid,
        )
        summary = {
            "target": "cardigann",
            "total": len(exported),
            "exported": sum(1 for r in exported if r.yaml_text is not None),
            "skipped": sum(1 for r in exported if r.status == "skipped"),
            "rejected_security": sum(1 for r in exported if r.status == "rejected_security"),
            "failed": sum(1 for r in exported if r.status == "failed"),
            "total_redacted_credentials": sum(r.redacted_count for r in exported),
            "results": [r.to_dict() for r in exported],
        }
        if args.report_out:
            args.report_out.parent.mkdir(parents=True, exist_ok=True)
            args.report_out.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(summary, ensure_ascii=False, indent=2))
        return 0 if summary["failed"] == 0 else 1

    results = load_and_convert_directory(
        args.source_dir,
        format_hint=args.format,
        allow_test_invalid=args.allow_test_invalid,
    )
    summary = summarize_results(results)
    valid_results = [r for r in results if r.site is not None]
    selected = _select_profile_sites(valid_results, args.profile)

    enforce_limit = not args.allow_over_limit and len(selected) <= MAX_CATALOG_SITES
    if not args.allow_over_limit and len(selected) > MAX_CATALOG_SITES:
        print(
            f"error: profile '{args.profile}' has {len(selected)} sites (> MAX_CATALOG_SITES={MAX_CATALOG_SITES}); "
            "pass --profile zh-pt / private-pt or --allow-over-limit for audit output",
            file=sys.stderr,
        )
        return 2

    pack_info = write_verified_pack(
        selected,
        args.output_dir,
        profile=args.profile,
        compact=not args.pretty,
        pack_revision=args.pack_revision,
        allow_test_invalid=args.allow_test_invalid,
        enforce_site_limit=enforce_limit,
    )
    payload: dict[str, Any] = {
        "summary": summary,
        "pack": pack_info.to_dict(),
    }
    if args.external_site_index and args.external_site_index.is_file():
        payload["external_site_cross_reference"] = cross_reference_external_site_index(
            results, args.external_site_index
        )
    if args.report_out:
        args.report_out.parent.mkdir(parents=True, exist_ok=True)
        args.report_out.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(payload["summary"], ensure_ascii=False, indent=2))
    print(json.dumps(payload["pack"], ensure_ascii=False, indent=2))
    return 0


def _load_sealed_source_sites(
    source_dir: Path,
    *,
    format_hint: str = "auto",
    allow_test_invalid: bool = False,
    skip_invalid_sources: bool = False,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    results = load_and_convert_directory(
        source_dir,
        format_hint=format_hint,
        allow_test_invalid=allow_test_invalid,
    )
    failed = [r for r in results if r.status == "failed"]
    rejected = [r for r in results if r.status == "rejected_security"]
    if not skip_invalid_sources and (failed or rejected):
        raise ValidationError(
            f"sealed source conversion rejected: failed={len(failed)}, rejected_security={len(rejected)}"
        )
    sites = [r.site for r in results if r.site is not None]
    stats = {
        "source_total": len(results),
        "source_valid": len(sites),
        "source_failed": len(failed),
        "source_rejected_security": len(rejected),
    }
    return sites, stats


def cmd_sync_upstream(args: argparse.Namespace) -> int:
    if args.sealed_source_dir is None and (args.sealed_dek_file is not None or args.sealed_dek_env is not None):
        raise ValidationError("--sealed-dek-file/--sealed-dek-env requires --sealed-source-dir")

    sealed_dek: bytes | None = None
    if args.sealed_source_dir is not None:
        sealed_dek = load_dek(dek_file=args.sealed_dek_file, dek_env=args.sealed_dek_env)

    overrides_path: Path | None = None
    if not args.no_overrides:
        overrides_path = args.overrides if args.overrides is not None else resolve_default_overrides_path()

    extra_sites_dir: Path | None = None
    if not args.no_extra_sites:
        extra_sites_dir = (
            args.extra_sites_dir
            if args.extra_sites_dir is not None
            else resolve_default_extra_sites_dir()
        )

    results, upstream_meta = sync_jackett_upstream(
        args.cache_dir,
        ref=args.ref,
        overrides_path=overrides_path,
        extra_sites_dir=extra_sites_dir,
    )
    summary = summarize_results(results)
    valid_results = [r for r in results if r.site is not None]
    selected = _select_profile_sites(valid_results, args.profile)

    if args.pack_revision:
        revision = args.pack_revision
    else:
        j_sha = upstream_meta["commit"][:12]
        revision = f"jackett-{j_sha}-{args.profile}"

    sealed_result = None
    filtered_sealed_sites: list[dict[str, Any]] | None = None
    sealed_dest_path: Path | None = None
    if args.sealed_source_dir is not None:
        assert sealed_dek is not None
        sealed_sites_raw, _sealed_stats = _load_sealed_source_sites(
            args.sealed_source_dir,
            format_hint=args.sealed_format,
            skip_invalid_sources=args.sealed_skip_invalid,
        )
        public_ids = {s["id"] for s in selected}
        seen_sealed_ids: set[str] = set()
        filtered_sealed_sites = []
        skipped_public_dups = 0
        for site in sealed_sites_raw:
            sid = site["id"]
            if sid in seen_sealed_ids:
                raise ValidationError(f"duplicate site id in sealed rules: '{sid}'")
            seen_sealed_ids.add(sid)
            if sid in public_ids:
                skipped_public_dups += 1
                continue
            filtered_sealed_sites.append(site)

        existing_manifest_path = args.output_dir / "site-pack.manifest.json"
        existing_sealed_meta: dict[str, Any] | None = None
        existing_sealed_bytes: bytes | None = None
        sealed_dest_path = resolve_sealed_pack_path(
            args.output_dir, SEALED_PACK_DEFAULT_MANIFEST_FILE, require_exists=False
        )
        if existing_manifest_path.is_file():
            try:
                existing_manifest = json.loads(existing_manifest_path.read_text(encoding="utf-8"))
                if isinstance(existing_manifest, dict) and isinstance(existing_manifest.get("sealed_pack"), dict):
                    existing_sealed_meta = existing_manifest["sealed_pack"]
            except (OSError, json.JSONDecodeError):
                existing_sealed_meta = None
        if existing_sealed_meta is not None and sealed_dest_path.is_file():
            existing_sealed_bytes = read_bounded(sealed_dest_path, MAX_SEALED_PACK_BYTES)

        sealed_build = build_sealed_pack(
            filtered_sealed_sites,
            sealed_dek,
            key_id=args.sealed_key_id,
            compact=not args.pretty,
            existing_binary=existing_sealed_bytes,
            existing_metadata=existing_sealed_meta,
            force=args.sealed_force,
            enforce_site_limit=not args.allow_over_limit,
        )
        sealed_result = {
            **sealed_build.to_dict(),
            "skipped_public_duplicates": skipped_public_dups,
        }
        pack_info = write_verified_pack(
            selected,
            args.output_dir,
            profile=args.profile,
            compact=not args.pretty,
            pack_revision=revision,
            enforce_site_limit=not args.allow_over_limit,
            sealed_pack=sealed_build.metadata,
        )
        if not sealed_build.skipped_reencryption:
            _atomic_write_bytes(sealed_dest_path, sealed_build.binary_bytes)
    else:
        pack_info = write_verified_pack(
            selected,
            args.output_dir,
            profile=args.profile,
            compact=not args.pretty,
            pack_revision=revision,
            enforce_site_limit=not args.allow_over_limit,
        )

    plugin_manifest_path: Path | None = args.plugin_manifest
    if plugin_manifest_path is None and not args.no_update_plugin_manifest:
        sibling = args.output_dir.parent / "landrive.plugin.json"
        if sibling.is_file():
            plugin_manifest_path = sibling
    egress_domains_count: int | None = None
    if plugin_manifest_path is not None and plugin_manifest_path.is_file():
        catalog_obj = json.loads(pack_info.catalog_path.read_text(encoding="utf-8"))
        egress_domains_count = sync_plugin_manifest_egress_allowlist(
            plugin_manifest_path,
            catalog_obj,
            extra_sites=filtered_sealed_sites,
        )

    payload: dict[str, Any] = {
        "upstream": upstream_meta,
        "summary": summary,
        "pack": pack_info.to_dict(),
    }
    if sealed_result is not None:
        payload["sealed_pack"] = sealed_result
    if egress_domains_count is not None:
        payload["plugin_manifest_egress_domains"] = egress_domains_count
    if args.external_site_index and args.external_site_index.is_file():
        payload["external_site_cross_reference"] = cross_reference_external_site_index(
            results, args.external_site_index
        )
    if args.report_out:
        args.report_out.parent.mkdir(parents=True, exist_ok=True)
        args.report_out.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(
        json.dumps(
            {
                "upstream": upstream_meta,
                "summary": {
                    k: summary[k]
                    for k in (
                        "total_files",
                        "passed_total",
                        "passed_full_fidelity",
                        "passed_adapted_with_gaps",
                        "rejected_security",
                        "failed",
                        "overall_pass_rate_percent",
                        "https_eligible_pass_rate_percent",
                        "total_redacted_credentials",
                    )
                },
                "pack": pack_info.to_dict(),
                **({"sealed_pack": sealed_result} if sealed_result is not None else {}),
                **(
                    {"plugin_manifest_egress_domains": egress_domains_count}
                    if egress_domains_count is not None
                    else {}
                ),
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


def _validate_pack(args: argparse.Namespace, *, audit: bool) -> dict[str, Any]:
    catalog_path = args.pack_dir / "site-pack.v1.json"
    manifest_path = args.pack_dir / "site-pack.manifest.json"
    catalog_bytes = read_bounded(catalog_path, MAX_SITE_PACK_BYTES)
    manifest_bytes = read_bounded(manifest_path, MAX_SITE_PACK_BYTES)
    catalog = parse_json_object(catalog_bytes)
    manifest = parse_json_object(manifest_bytes)
    validate_manifest(
        manifest,
        catalog_bytes,
        catalog,
        allow_test_invalid=args.allow_test_invalid,
        enforce_site_limit=not args.allow_over_limit,
    )
    plugin_manifest: dict[str, Any] | None = None
    sibling_plugin_manifest = args.pack_dir.parent / "landrive.plugin.json"
    if sibling_plugin_manifest.is_file():
        plugin_bytes = read_bounded(sibling_plugin_manifest, MAX_SITE_PACK_BYTES)
        plugin_manifest = parse_json_object(plugin_bytes)
        validate_plugin_manifest(plugin_manifest, allow_test_invalid=args.allow_test_invalid)
        pm_hits = scan_output_redlines(plugin_bytes.decode("utf-8"), parsed_obj=plugin_manifest)
        if pm_hits:
            raise ValidationError(f"plugin manifest redline scan failed: {', '.join(pm_hits)}")

    if audit:
        if plugin_manifest is None:
            raise ValidationError("rule audit requires a sibling landrive.plugin.json")
        if len(catalog_bytes) > plugin_manifest["resources"].get("max_pack_bytes", 0):
            raise ValidationError("catalog exceeds the declared pack size limit")
    sealed_summary: dict[str, Any] | None = None
    if "sealed_pack" in manifest:
        dek_bytes: bytes | None = None
        if args.dek_file is not None or args.dek_env is not None:
            dek_bytes = load_dek(dek_file=args.dek_file, dek_env=args.dek_env)
        sealed_summary = validate_sealed_pack_in_dir(
            args.pack_dir,
            manifest["sealed_pack"],
            dek_bytes=dek_bytes,
            public_site_count=manifest["site_count"],
            plugin_manifest=plugin_manifest,
            audit_public_sites=catalog["sites"] if audit else None,
            allow_test_invalid=args.allow_test_invalid,
            enforce_site_limit=not args.allow_over_limit,
        )

    hits = sorted(
        set(
            scan_output_redlines(catalog_bytes.decode("utf-8"), parsed_obj=catalog)
            + scan_output_redlines(manifest_bytes.decode("utf-8"), parsed_obj=manifest)
        )
    )
    if hits:
        raise ValidationError(f"redline scan failed: {', '.join(hits)}")
    output: dict[str, Any] = {
        "valid": True,
        "pack_revision": manifest["pack_revision"],
        "site_count": manifest["site_count"],
        "catalog_bytes": len(catalog_bytes),
        "catalog_sha256": manifest["catalog_sha256"],
    }
    if sealed_summary is not None:
        output["sealed_pack"] = sealed_summary
    if audit:
        opaque = 0
        if not sealed_summary or not sealed_summary["decrypted_verified"]:
            opaque = sealed_summary["site_count"] if sealed_summary else 0
            audit_rules(
                catalog["sites"], plugin_manifest, opaque_site_count=opaque,
                allow_test_invalid=args.allow_test_invalid,
            )
        output["rule_audit"] = "public-only" if opaque else "exact"
        output["egress_count"] = len(plugin_manifest["egress_allowlist"])
    return output


def cmd_validate(args: argparse.Namespace) -> int:
    report = _validate_pack(args, audit=args.audit_rules)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


def cmd_sealed_pack_build(args: argparse.Namespace) -> int:
    dek = load_dek(dek_file=args.dek_file, dek_env=args.dek_env)
    sealed_sites, source_stats = _load_sealed_source_sites(
        args.source_dir,
        format_hint=args.format,
        allow_test_invalid=args.allow_test_invalid,
        skip_invalid_sources=args.skip_invalid_sources,
    )
    plugin_manifest_path: Path | None = args.plugin_manifest
    if plugin_manifest_path is None and not args.no_update_plugin_manifest:
        sibling = args.pack_dir.parent / "landrive.plugin.json"
        if sibling.is_file():
            plugin_manifest_path = sibling

    result = write_sealed_pack_to_dir(
        sealed_sites,
        args.pack_dir,
        dek,
        key_id=args.key_id,
        compact=not args.pretty,
        force=args.force,
        plugin_manifest_path=plugin_manifest_path,
        allow_test_invalid=args.allow_test_invalid,
        enforce_site_limit=not args.allow_over_limit,
    )
    print(
        json.dumps(
            {
                **source_stats,
                **result.to_dict(),
                "plugin_manifest_updated": bool(plugin_manifest_path and plugin_manifest_path.is_file()),
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


def _sealed_metadata(pack_dir: Path, *, enforce_site_limit: bool = True) -> dict[str, Any]:
    manifest = parse_json_object(read_bounded(pack_dir / "site-pack.manifest.json", MAX_SITE_PACK_BYTES))
    if type(manifest.get("schema_version")) is not int or manifest["schema_version"] != SCHEMA_VERSION:
        raise ValidationError("unsupported manifest schema_version")
    if "sealed_pack" not in manifest:
        raise ValidationError("manifest has no sealed_pack entry")
    validate_sealed_pack_metadata(manifest["sealed_pack"], enforce_site_limit=enforce_site_limit)
    return manifest["sealed_pack"]


def cmd_sealed_pack_inspect(args: argparse.Namespace) -> int:
    if args.pack_dir is not None:
        sealed_meta = _sealed_metadata(args.pack_dir)
        sealed_path = resolve_sealed_pack_path(args.pack_dir, sealed_meta["file"], require_exists=True)
        info = inspect_sealed_metadata(sealed_path)
        info["manifest_sealed_pack"] = sealed_meta
        info["matches_manifest"] = (
            info["sha256"] == sealed_meta["sha256"]
            and info["byte_length"] == sealed_meta["byte_length"]
            and info["key_id"] == sealed_meta["key_id"]
            and info["format"] == sealed_meta["format"]
        )
        print(json.dumps(info, ensure_ascii=False, indent=2))
        return 0 if info["matches_manifest"] else 1

    info = inspect_sealed_metadata(args.file)
    print(json.dumps(info, ensure_ascii=False, indent=2))
    return 0


def cmd_sealed_pack_verify(args: argparse.Namespace) -> int:
    report = _validate_pack(args, audit=(args.pack_dir.parent / "landrive.plugin.json").is_file())
    if "sealed_pack" not in report:
        raise ValidationError("manifest has no sealed_pack entry")
    print(json.dumps({"valid": True, **report["sealed_pack"]}, ensure_ascii=False, indent=2))
    return 0


def cmd_sealed_pack_decrypt(args: argparse.Namespace) -> int:
    dek = load_dek(dek_file=args.dek_file, dek_env=args.dek_env)
    expected_metadata: dict[str, Any] | None = None
    if args.pack_dir is not None:
        expected_metadata = _sealed_metadata(args.pack_dir, enforce_site_limit=not args.allow_over_limit)
        sealed_path = resolve_sealed_pack_path(args.pack_dir, expected_metadata["file"], require_exists=True)
    else:
        sealed_path = args.file

    payload = decrypt_sealed_pack(
        sealed_path,
        dek,
        expected_metadata=expected_metadata,
        allow_test_invalid=args.allow_test_invalid,
        enforce_site_limit=not args.allow_over_limit,
    )
    envelope = payload.to_envelope_dict()
    if args.pretty:
        rendered = json.dumps(envelope, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    else:
        rendered = json.dumps(envelope, ensure_ascii=False, separators=(",", ":"), sort_keys=True) + "\n"
    if args.output is not None:
        _atomic_write_bytes(args.output, rendered.encode("utf-8"))
        print(
            json.dumps(
                {
                    "decrypted": True,
                    "output": str(args.output),
                    "key_id": payload.key_id,
                    "site_count": len(payload.sites),
                    "plaintext_sha256": payload.plaintext_sha256,
                },
                ensure_ascii=False,
                indent=2,
            )
        )
    else:
        print(rendered, end="")
    return 0


def cmd_sealed_pack_sync_private(args: argparse.Namespace) -> int:
    dek = load_dek(dek_file=args.dek_file, dek_env=args.dek_env)
    plugin_manifest_path: Path | None = args.plugin_manifest
    if plugin_manifest_path is None and not args.no_update_plugin_manifest:
        sibling = args.pack_dir.parent / "landrive.plugin.json"
        if sibling.is_file():
            plugin_manifest_path = sibling

    result = sync_private_source_to_sealed_pack(
        args.private_source_dir,
        args.pack_dir,
        dek,
        key_id=args.key_id,
        plugin_manifest_path=plugin_manifest_path,
        format_hint=args.format,
        compact=not args.pretty,
        force=args.force,
        skip_invalid_sources=args.skip_invalid_sources,
        allow_test_invalid=args.allow_test_invalid,
        enforce_site_limit=not args.allow_over_limit,
    )
    summary = result.to_dict()
    rendered = json.dumps(summary, ensure_ascii=False, indent=2) + "\n"
    if args.summary_out is not None:
        _atomic_write_bytes(args.summary_out, rendered.encode("utf-8"))
    print(rendered, end="")
    return 0


def cmd_sealed_pack_check_changed_paths(args: argparse.Namespace) -> int:
    changed_paths = check_repo_sealed_sync_changed_paths(args.repo_root)
    payload = {
        "clean": True,
        "changed_count": len(changed_paths),
        "changed_paths": changed_paths,
    }
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0


def cmd_check_redlines(args: argparse.Namespace) -> int:
    violations = scan_repository_redlines(
        args.repo_root,
        check_git_commits=args.check_git_commits,
    )
    payload = {
        "clean": len(violations) == 0,
        "repo_root": ".",
        "checked_git_commits": bool(args.check_git_commits),
        "violation_count": len(violations),
        "violations": violations,
    }
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0 if not violations else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="LanDrive PT Sites declarative pack sync, conversion, and validation CLI")
    sub = p.add_subparsers(dest="command", required=True)

    c = sub.add_parser("convert", help="Convert local Cardigann YAML or compat-site-schema YAML/JSON rules")
    c.add_argument("--source-dir", type=Path, required=True)
    c.add_argument("--output-dir", type=Path, required=True)
    c.add_argument(
        "--format",
        choices=("auto", "cardigann", "compat-site-schema", "external-site-json"),
        default="auto",
    )
    c.add_argument("--target", choices=("site-pack", "cardigann"), default="site-pack")
    c.add_argument("--profile", choices=("zh-pt", "private-pt", "public-bt", "all"), default="all")
    c.add_argument("--pack-revision", default=None)
    c.add_argument("--report-out", type=Path, default=None)
    c.add_argument("--external-site-index", type=Path, default=None)
    c.add_argument("--pretty", action="store_true")
    c.add_argument("--allow-test-invalid", action="store_true")
    c.add_argument("--allow-over-limit", action="store_true")
    c.set_defaults(func=cmd_convert)

    s = sub.add_parser(
        "sync-upstream",
        help="Sync open-source Jackett Cardigann YAML definitions with local overrides and pack verification",
    )
    s.add_argument("--cache-dir", type=Path, default=Path(".cache/upstream-cache"))
    s.add_argument("--output-dir", type=Path, default=Path("plugins/pt-sites-pack/pack"))
    s.add_argument("--ref", default=None, help="Optional git ref for Jackett upstream")
    s.add_argument(
        "--overrides",
        type=Path,
        default=None,
        help="Optional YAML file of minimal local per-site overrides (defaults to overrides/site-overrides.yml)",
    )
    s.add_argument("--no-overrides", action="store_true", help="Disable local per-site overrides during sync")
    s.add_argument(
        "--extra-sites-dir",
        type=Path,
        default=None,
        help="Optional directory of local Cardigann YAML overlay definitions merged alongside Jackett upstream (defaults to extra-sites/)",
    )
    s.add_argument(
        "--no-extra-sites",
        action="store_true",
        help="Disable local extra-sites/ overlay directory during sync",
    )
    s.add_argument(
        "--plugin-manifest",
        type=Path,
        default=None,
        help="Optional landrive.plugin.json path whose egress_allowlist will be synchronized with the pack",
    )
    s.add_argument(
        "--no-update-plugin-manifest",
        action="store_true",
        help="Skip updating sibling landrive.plugin.json egress_allowlist during sync",
    )
    s.add_argument(
        "--sealed-source-dir",
        type=Path,
        default=None,
        help="Optional directory of private rules to seal into sealed-rules.v1.bin and mount on site-pack.manifest.json",
    )
    s.add_argument(
        "--sealed-format",
        choices=("auto", "cardigann", "compat-site-schema", "external-site-json"),
        default="auto",
        help="Input rule format for --sealed-source-dir",
    )
    s.add_argument(
        "--sealed-dek-file",
        type=Path,
        default=None,
        help="Path to 32-byte DEK (raw binary, 64-char hex, or Base64) used with --sealed-source-dir",
    )
    s.add_argument(
        "--sealed-dek-env",
        default=None,
        help="Environment variable holding 32-byte DEK (hex or Base64) used with --sealed-source-dir",
    )
    s.add_argument(
        "--sealed-key-id",
        default=DEFAULT_SEALED_KEY_ID,
        help=f"Key ID embedded in sealed-rules.v1.bin header (default: {DEFAULT_SEALED_KEY_ID})",
    )
    s.add_argument(
        "--sealed-force",
        action="store_true",
        help="Force re-encryption of sealed-rules.v1.bin even when plaintext_sha256 is unchanged",
    )
    s.add_argument(
        "--sealed-skip-invalid",
        action="store_true",
        help="Skip invalid or rejected entries inside --sealed-source-dir instead of failing closed",
    )
    s.add_argument("--profile", choices=("zh-pt", "private-pt", "public-bt", "all"), default="all")
    s.add_argument("--pack-revision", default=None)
    s.add_argument("--report-out", type=Path, default=None)
    s.add_argument("--external-site-index", type=Path, default=None)
    s.add_argument("--pretty", action="store_true")
    s.add_argument("--allow-over-limit", action="store_true")
    s.set_defaults(func=cmd_sync_upstream)

    v = sub.add_parser("validate", help="Validate a generated site-pack.v1.json and site-pack.manifest.json")
    v.add_argument("--pack-dir", type=Path, required=True)
    v.add_argument(
        "--audit-rules",
        action="store_true",
        help="Audit selectors, identifier collisions and egress. Supply a DEK to include sealed rules.",
    )
    v.add_argument("--dek-file", type=Path, default=None, help="Optional DEK file to also decrypt-verify sealed_pack")
    v.add_argument("--dek-env", default=None, help="Optional DEK env var to also decrypt-verify sealed_pack")
    v.add_argument("--allow-test-invalid", action="store_true")
    v.add_argument("--allow-over-limit", action="store_true")
    v.set_defaults(func=cmd_validate)

    sp = sub.add_parser(
        "sealed-pack",
        help="Build, inspect, verify, or decrypt AES-256-GCM sealed private-rules packs (ldpk1)",
    )
    sp_sub = sp.add_subparsers(dest="sealed_action", required=True)

    sp_build = sp_sub.add_parser(
        "build",
        help="Encrypt sealed private-rules into sealed-rules.v1.bin and mount sealed_pack on site-pack.manifest.json",
    )
    sp_build.add_argument("--source-dir", type=Path, required=True)
    sp_build.add_argument("--pack-dir", type=Path, required=True)
    sp_build_dek = sp_build.add_mutually_exclusive_group(required=True)
    sp_build_dek.add_argument("--dek-file", type=Path, default=None)
    sp_build_dek.add_argument("--dek-env", default=None)
    sp_build.add_argument("--key-id", default=DEFAULT_SEALED_KEY_ID)
    sp_build.add_argument(
        "--format",
        choices=("auto", "cardigann", "compat-site-schema", "external-site-json"),
        default="auto",
    )
    sp_build.add_argument("--plugin-manifest", type=Path, default=None)
    sp_build.add_argument("--no-update-plugin-manifest", action="store_true")
    sp_build.add_argument("--force", action="store_true")
    sp_build.add_argument("--skip-invalid-sources", action="store_true")
    sp_build.add_argument("--pretty", action="store_true")
    sp_build.add_argument("--allow-test-invalid", action="store_true")
    sp_build.add_argument("--allow-over-limit", action="store_true")
    sp_build.set_defaults(func=cmd_sealed_pack_build)

    sp_inspect = sp_sub.add_parser(
        "inspect",
        help="Inspect ldpk1 binary header, digest, and optional manifest alignment without a DEK",
    )
    sp_inspect_src = sp_inspect.add_mutually_exclusive_group(required=True)
    sp_inspect_src.add_argument("--file", type=Path, default=None)
    sp_inspect_src.add_argument("--pack-dir", type=Path, default=None)
    sp_inspect.set_defaults(func=cmd_sealed_pack_inspect)

    sp_verify = sp_sub.add_parser(
        "verify",
        help="Validate sealed_pack metadata, binary framing/SHA-256, and optional full decryption",
    )
    sp_verify.add_argument("--pack-dir", type=Path, required=True)
    sp_verify_dek = sp_verify.add_mutually_exclusive_group(required=False)
    sp_verify_dek.add_argument("--dek-file", type=Path, default=None)
    sp_verify_dek.add_argument("--dek-env", default=None)
    sp_verify.add_argument("--allow-test-invalid", action="store_true")
    sp_verify.add_argument("--allow-over-limit", action="store_true")
    sp_verify.set_defaults(func=cmd_sealed_pack_verify)

    sp_decrypt = sp_sub.add_parser(
        "decrypt",
        help="Decrypt and fail-closed verify an ldpk1 sealed rules binary",
    )
    sp_decrypt_src = sp_decrypt.add_mutually_exclusive_group(required=True)
    sp_decrypt_src.add_argument("--file", type=Path, default=None)
    sp_decrypt_src.add_argument("--pack-dir", type=Path, default=None)
    sp_decrypt_dek = sp_decrypt.add_mutually_exclusive_group(required=True)
    sp_decrypt_dek.add_argument("--dek-file", type=Path, default=None)
    sp_decrypt_dek.add_argument("--dek-env", default=None)
    sp_decrypt.add_argument("--output", type=Path, default=None)
    sp_decrypt.add_argument("--pretty", action="store_true")
    sp_decrypt.add_argument("--allow-test-invalid", action="store_true")
    sp_decrypt.add_argument("--allow-over-limit", action="store_true")
    sp_decrypt.set_defaults(func=cmd_sealed_pack_decrypt)

    sp_sync_priv = sp_sub.add_parser(
        "sync-private",
        help="Sync staged private sites/ + overrides/ + config.json into sealed-rules.v1.bin with neutral count-only output",
    )
    sp_sync_priv.add_argument("--private-source-dir", type=Path, required=True)
    sp_sync_priv.add_argument("--pack-dir", type=Path, default=Path("plugins/pt-sites-pack/pack"))
    sp_sync_priv_dek = sp_sync_priv.add_mutually_exclusive_group(required=True)
    sp_sync_priv_dek.add_argument("--dek-file", type=Path, default=None)
    sp_sync_priv_dek.add_argument("--dek-env", default=None)
    sp_sync_priv.add_argument("--key-id", default=DEFAULT_SEALED_KEY_ID)
    sp_sync_priv.add_argument(
        "--format",
        choices=("auto", "cardigann", "compat-site-schema", "external-site-json"),
        default="cardigann",
    )
    sp_sync_priv.add_argument("--plugin-manifest", type=Path, default=None)
    sp_sync_priv.add_argument("--no-update-plugin-manifest", action="store_true")
    sp_sync_priv.add_argument("--force", action="store_true")
    sp_sync_priv.add_argument("--skip-invalid-sources", action="store_true")
    sp_sync_priv.add_argument("--pretty", action="store_true")
    sp_sync_priv.add_argument("--allow-test-invalid", action="store_true")
    sp_sync_priv.add_argument("--allow-over-limit", action="store_true")
    sp_sync_priv.add_argument("--summary-out", type=Path, default=None)
    sp_sync_priv.set_defaults(func=cmd_sealed_pack_sync_private)

    sp_check_paths = sp_sub.add_parser(
        "check-changed-paths",
        help="Verify git working tree changes stay strictly inside the sealed-sync file whitelist",
    )
    sp_check_paths.add_argument("--repo-root", type=Path, default=Path("."))
    sp_check_paths.set_defaults(func=cmd_sealed_pack_check_changed_paths)

    r = sub.add_parser(
        "check-redlines",
        help="Static zero-brand, zero-secret, and zero-privacy-leak gate across repository files and git commits",
    )
    r.add_argument("--repo-root", type=Path, default=Path("."))
    r.add_argument("--check-git-commits", action="store_true")
    r.set_defaults(func=cmd_check_redlines)

    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args))
    except (ValidationError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
