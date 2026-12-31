#!/usr/bin/env python3
"""Deterministic multi-platform target digest stamper and sites.v1.json egress verifier
for managed-native-process manifests (Python stdlib only)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from urllib.parse import urlsplit

# Keep the standalone verifier usable on runners without the pack dependencies.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src" / "landrive_pt_sites"))
from artifacts import (  # noqa: E402
    TargetSpec,
    build_targets_list,
    canonical_entry_path,
    parse_json_object,
    parse_target_spec,
    read_bounded,
    verify_targets,
)

MAX_NATIVE_EGRESS_HOSTS = 8


def read_manifest(path: Path) -> dict:
    manifest = parse_json_object(read_bounded(path, 256 * 1024))
    runtime = manifest.get("runtime")
    if any(type(manifest.get(key)) is not int or manifest[key] != 1 for key in ("manifest_version", "host_api_major")):
        raise ValueError("manifest_version and host_api_major must equal 1")
    if not isinstance(runtime, dict) or runtime.get("kind") != "managed-native-process":
        raise ValueError("expected a managed-native-process manifest")
    if runtime.get("protocol") != "stdio-framed-jsonrpc-v1":
        raise ValueError("unexpected native process protocol")
    if manifest.get("plugin_id") not in ("org.exlany.pt-api-adapters", "org.exlany.pt-api-adapters-ext"):
        raise ValueError("unknown adapter plugin")
    return manifest


def write_manifest(path: Path, manifest: dict) -> None:
    path.write_bytes((json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))


def derive_egress_allowlist_from_sites(
    sites_path: Path,
    package_id: str,
) -> list[dict[str, object]]:
    catalog = parse_json_object(read_bounded(sites_path, 256 * 1024))
    if (
        type(catalog.get("schema_version")) is not int
        or catalog["schema_version"] != 1
        or catalog.get("catalog_kind") != "pt-api-adapters-sites@1"
        or not isinstance(catalog.get("sites"), list)
    ):
        raise ValueError(f"{sites_path}: unsupported sites catalog header")
    hosts: set[str] = set()
    for site in catalog["sites"]:
        if not isinstance(site, dict):
            raise ValueError("invalid site entry")
        if site.get("package_id") != package_id:
            continue
        parsed = urlsplit(str(site.get("api_base_url", "")))
        if not parsed.hostname or site.get("api_base_url") != f"https://{parsed.hostname}":
            raise ValueError(f"{sites_path}: invalid api_base_url for site {site.get('site_id')!r}")
        hosts.add(parsed.hostname.lower())
    if not (1 <= len(hosts) <= MAX_NATIVE_EGRESS_HOSTS):
        raise ValueError(
            f"{sites_path}: package {package_id!r} host count {len(hosts)} out of bounds 1..={MAX_NATIVE_EGRESS_HOSTS}"
        )
    return [
        {"domain": host, "port": 443, "purpose": "search_and_fetch"}
        for host in sorted(hosts)
    ]


def sync_manifest_egress(manifest_path: Path, sites_path: Path) -> list[dict[str, object]]:
    manifest = read_manifest(manifest_path)
    package_id = str(manifest.get("plugin_id", ""))
    expected = derive_egress_allowlist_from_sites(sites_path, package_id)
    manifest["egress_allowlist"] = expected
    write_manifest(manifest_path, manifest)
    return expected


def verify_manifest_egress(manifest_path: Path, sites_path: Path) -> None:
    manifest = read_manifest(manifest_path)
    package_id = str(manifest.get("plugin_id", ""))
    expected = derive_egress_allowlist_from_sites(sites_path, package_id)
    actual = manifest.get("egress_allowlist")
    if actual != expected or any(type(entry["port"]) is not int for entry in actual):
        raise ValueError("egress_allowlist drifted from sites.v1.json")


def stamp_manifest(manifest_path: Path, target_specs: list[TargetSpec]) -> list[dict]:
    manifest = read_manifest(manifest_path)
    manifest["runtime"]["targets"] = build_targets_list(target_specs)
    write_manifest(manifest_path, manifest)
    return manifest["runtime"]["targets"]


def verify_manifest_targets(manifest_path: Path, target_specs: list[TargetSpec]) -> None:
    verify_targets(read_manifest(manifest_path)["runtime"].get("targets"), target_specs)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Stamp and/or verify SHA-256 target digests and sites.v1.json egress allowlists "
            "in managed-native-process manifests."
        )
    )
    parser.add_argument(
        "--manifest",
        action="append",
        required=True,
        help="Path to landrive.plugin.json (repeatable).",
    )
    parser.add_argument(
        "--target",
        action="append",
        default=[],
        help="Target binary specification in os:arch:binary_path format (repeatable).",
    )
    parser.add_argument(
        "--sites",
        default=None,
        help="Optional path to declarative sites.v1.json for egress_allowlist sync/verification.",
    )
    parser.add_argument("--stamp", action="store_true", help="Write computed target entries into manifest(s).")
    parser.add_argument("--verify", action="store_true", help="Verify manifest target entries match binaries.")
    parser.add_argument(
        "--sync-egress",
        action="store_true",
        help="Derive and update egress_allowlist from --sites before stamping/verifying.",
    )
    parser.add_argument(
        "--verify-egress",
        action="store_true",
        help="Verify manifest egress_allowlist strictly matches --sites.",
    )
    args = parser.parse_args(argv)

    if not any((args.stamp, args.verify, args.sync_egress, args.verify_egress)):
        parser.error("at least one of --stamp, --verify, --sync-egress, or --verify-egress is required")
    if (args.stamp or args.verify) and not args.target:
        parser.error("--target is required with --stamp or --verify")
    if (args.sync_egress or args.verify_egress) and not args.sites:
        parser.error("--sites is required with --sync-egress or --verify-egress")

    specs = [parse_target_spec(raw) for raw in args.target]
    manifests = [Path(p) for p in args.manifest]
    sites_path = Path(args.sites) if args.sites else None

    for manifest_path in manifests:
        if args.sync_egress and sites_path is not None:
            sync_manifest_egress(manifest_path, sites_path)
        if args.stamp:
            stamp_manifest(manifest_path, specs)
        if args.verify_egress and sites_path is not None:
            verify_manifest_egress(manifest_path, sites_path)
        if args.verify:
            verify_manifest_targets(manifest_path, specs)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(1) from None
