#!/usr/bin/env python3
"""Deterministic sync and drift verifier for declarative sites.v1.json and native plugin manifests.

Reads ``plugins/pt-api-adapters/sites.v1.json``, validates it against
``plugins/pt-api-adapters/schemas/sites.v1.schema.json`` and security invariants, derives
``egress_allowlist`` and schema site enums for ``org.exlany.pt-api-adapters`` and
``org.exlany.pt-api-adapters-ext`` (strictly obeying ``manifest_version = 1`` and the host
``<= 8`` egress ceiling), and optionally stamps/verifies release binary SHA-256 digests.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from landrive_pt_sites.native_adapters import (  # noqa: E402
    CORE_PLUGIN_ID,
    DEFAULT_PACKAGE_REL_DIRS,
    DEFAULT_SITES_REL_PATH,
    DEFAULT_SITES_SCHEMA_REL_PATH,
    EXT_PLUGIN_ID,
    load_and_validate_sites_catalog,
    parse_target_spec,
    sync_package_manifest_and_schemas,
    verify_package_manifest_and_schemas,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Synchronize and/or verify native plugin manifests (egress_allowlist + target SHA-256 "
            "digests) and schemas from declarative sites.v1.json."
        )
    )
    parser.add_argument(
        "--repo-root",
        default=str(REPO_ROOT),
        help="Repository root directory (default: auto-detected).",
    )
    parser.add_argument(
        "--sites",
        default=None,
        help=f"Path to sites.v1.json (default: <repo-root>/{DEFAULT_SITES_REL_PATH.as_posix()}).",
    )
    parser.add_argument(
        "--schema",
        default=None,
        help=(
            "Path to sites.v1.schema.json "
            f"(default: <repo-root>/{DEFAULT_SITES_SCHEMA_REL_PATH.as_posix()})."
        ),
    )
    parser.add_argument(
        "--core-dir",
        default=None,
        help="Override path to core native plugin directory (org.exlany.pt-api-adapters).",
    )
    parser.add_argument(
        "--ext-dir",
        default=None,
        help="Override path to extended native plugin directory (org.exlany.pt-api-adapters-ext).",
    )
    parser.add_argument(
        "--target",
        action="append",
        default=[],
        help="Target binary specification in os:arch:binary_path format (repeatable).",
    )
    parser.add_argument(
        "--sync",
        action="store_true",
        help="Update egress_allowlist, schema site enums, and optional target digests in manifests.",
    )
    parser.add_argument(
        "--check",
        "--verify",
        dest="check",
        action="store_true",
        help="Verify manifests, schemas, and optional target digests have zero drift from sites.v1.json.",
    )
    args = parser.parse_args(argv)

    if not args.sync and not args.check:
        parser.error("at least one of --sync or --check is required")

    root = Path(args.repo_root).resolve()
    sites_path = Path(args.sites) if args.sites else root / DEFAULT_SITES_REL_PATH
    schema_path = Path(args.schema) if args.schema else root / DEFAULT_SITES_SCHEMA_REL_PATH
    package_dirs = {
        CORE_PLUGIN_ID: Path(args.core_dir) if args.core_dir else root / DEFAULT_PACKAGE_REL_DIRS[CORE_PLUGIN_ID],
        EXT_PLUGIN_ID: Path(args.ext_dir) if args.ext_dir else root / DEFAULT_PACKAGE_REL_DIRS[EXT_PLUGIN_ID],
    }
    target_specs = [parse_target_spec(raw) for raw in args.target]

    catalog = load_and_validate_sites_catalog(sites_path, schema_path=schema_path)

    if args.sync:
        changed: list[Path] = []
        for pkg_id, pkg_dir in package_dirs.items():
            changed.extend(
                sync_package_manifest_and_schemas(
                    catalog,
                    pkg_id,
                    pkg_dir,
                    target_specs=target_specs or None,
                )
            )
        print(
            f"synced {len(catalog['sites'])} sites across {len(package_dirs)} native manifests "
            f"(updated {len(changed)} file(s))"
        )

    if args.check:
        all_errors: list[str] = []
        for pkg_id, pkg_dir in package_dirs.items():
            all_errors.extend(
                verify_package_manifest_and_schemas(
                    catalog,
                    pkg_id,
                    pkg_dir,
                    target_specs=target_specs or None,
                )
            )
        if all_errors:
            for err in all_errors:
                print(f"ERROR: {err}", file=sys.stderr)
            return 1
        print(
            f"verified {len(catalog['sites'])} sites and zero egress/schema drift across "
            f"{len(package_dirs)} native manifests"
        )

    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(1) from None
