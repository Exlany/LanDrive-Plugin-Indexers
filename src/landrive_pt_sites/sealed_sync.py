"""Private-source to public sealed-pack synchronization, filtering, and git safety gates.

All outputs, summaries, commit messages, and error paths intentionally omit private site IDs,
names, domains, filenames, and encryption key material so public CI logs remain leakage-free.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
import json
from pathlib import Path
import subprocess
from typing import Any

import yaml

from landrive_pt_sites.cardigann import convert_cardigann_site
from landrive_pt_sites.compat_schema import convert_compat_site, is_compat_site_doc
from landrive_pt_sites.models import (
    DEFAULT_SEALED_KEY_ID,
    SEALED_PACK_DEFAULT_MANIFEST_FILE,
    SITE_ID_RE,
    ValidationError,
    validate_manifest,
    validate_site_definition,
)
from landrive_pt_sites.overrides import (
    _audit_override_value,
    apply_cardigann_override,
    apply_site_definition_override,
    deep_merge_dict,
    load_site_overrides,
)
from landrive_pt_sites.sealed_pack import (
    resolve_sealed_pack_path,
    validate_dek,
    write_sealed_pack_to_dir,
)
from landrive_pt_sites.security import (
    MAX_INPUT_FILE_BYTES,
    SecurityRejectionError,
    has_control_chars,
    normalize_public_domain,
    safe_load_yaml,
    scan_output_redlines,
)
from landrive_pt_sites.sync import _iter_source_entries

DEFAULT_PRIVATE_SITES_SUBDIR = "sites"
DEFAULT_PRIVATE_OVERRIDES_SUBDIR = "overrides"
DEFAULT_PRIVATE_CONFIG_FILENAME = "config.json"

ALLOWED_SEALED_SYNC_CHANGED_PATHS: frozenset[str] = frozenset({
    "plugins/pt-sites-pack/pack/sealed-rules.v1.bin",
    "plugins/pt-sites-pack/pack/site-pack.manifest.json",
    "plugins/pt-sites-pack/landrive.plugin.json",
})

_STRUCTURED_OVERRIDE_KEYS = frozenset({"reason", "cardigann_patch", "site_patch"})


@dataclass(frozen=True)
class PrivateSealedSyncResult:
    """Neutral aggregate result from synchronizing a staged private source into `sealed-rules.v1.bin`.

    Intentionally excludes all private site IDs, site names, domains, filenames, and key material.
    """

    source_total: int
    excluded_by_config: int
    converted_valid: int
    conversion_failed: int
    conversion_rejected_security: int
    overrides_applied_count: int
    skipped_public_id_overlap: int
    skipped_public_domain_overlap: int
    sealed_site_count: int
    key_id: str
    plaintext_sha256: str | None
    binary_sha256: str | None
    byte_length: int | None
    skipped_reencryption: bool
    no_op_empty_initial: bool
    changed: bool
    egress_domains_count: int | None
    commit_message: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_total": self.source_total,
            "excluded_by_config": self.excluded_by_config,
            "converted_valid": self.converted_valid,
            "conversion_failed": self.conversion_failed,
            "conversion_rejected_security": self.conversion_rejected_security,
            "overrides_applied_count": self.overrides_applied_count,
            "skipped_public_id_overlap": self.skipped_public_id_overlap,
            "skipped_public_domain_overlap": self.skipped_public_domain_overlap,
            "sealed_site_count": self.sealed_site_count,
            "key_id": self.key_id,
            "plaintext_sha256": self.plaintext_sha256,
            "binary_sha256": self.binary_sha256,
            "byte_length": self.byte_length,
            "skipped_reencryption": self.skipped_reencryption,
            "no_op_empty_initial": self.no_op_empty_initial,
            "changed": self.changed,
            "egress_domains_count": self.egress_domains_count,
            "commit_message": self.commit_message,
        }


def format_sealed_sync_commit_message(site_count: int) -> str:
    """Formats a neutral ASCII English count-only commit message without any site names or IDs."""
    if not isinstance(site_count, int) or isinstance(site_count, bool) or site_count < 0:
        raise ValidationError("site_count must be a non-negative integer")
    noun = "site" if site_count == 1 else "sites"
    return f"chore(pack): refresh sealed site rules ({site_count} {noun})"


def normalize_overlap_host(raw_domain: str, *, allow_test_invalid: bool = False) -> str:
    """Normalizes a public domain for overlap detection, stripping an optional `www.` prefix."""
    host = normalize_public_domain(raw_domain, allow_test_invalid=allow_test_invalid)
    return host[4:] if host.startswith("www.") and len(host) > 4 else host


def collect_catalog_public_keys(
    catalog: dict[str, Any],
    *,
    allow_test_invalid: bool = False,
) -> tuple[set[str], set[str]]:
    """Extracts public site IDs and normalized primary/mirror hosts from `site-pack.v1.json`."""
    public_ids: set[str] = set()
    public_hosts: set[str] = set()
    for site in catalog.get("sites", []):
        if not isinstance(site, dict):
            continue
        sid = str(site.get("id") or "").strip().lower()
        if sid:
            public_ids.add(sid)
        domain = site.get("domain")
        if isinstance(domain, str) and domain.strip():
            public_hosts.add(normalize_overlap_host(domain, allow_test_invalid=allow_test_invalid))
        for mirror in site.get("ext_domains") or []:
            if isinstance(mirror, str) and mirror.strip():
                public_hosts.add(normalize_overlap_host(mirror, allow_test_invalid=allow_test_invalid))
    return public_ids, public_hosts


def load_private_sync_config(config_path: Path | None) -> set[str]:
    """Loads `exclude_ids` from an optional private-source `config.json` (fail-closed)."""
    if config_path is None or (not config_path.exists() and not config_path.is_symlink()):
        return set()
    parent_root = config_path.parent.resolve()
    resolved = config_path.resolve(strict=True)
    if not resolved.is_relative_to(parent_root):
        raise ValidationError("private sync config symlink escapes source directory")
    if not resolved.is_file():
        raise ValidationError("private sync config path is not a regular file")
    raw_bytes = resolved.read_bytes()
    if len(raw_bytes) > MAX_INPUT_FILE_BYTES:
        raise ValidationError("private sync config exceeds maximum file size")
    try:
        doc = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValidationError("private sync config is not valid UTF-8 JSON") from exc
    if not isinstance(doc, dict):
        raise ValidationError("private sync config root must be a JSON object")

    raw_exclude = doc.get("exclude_ids", [])
    if not isinstance(raw_exclude, list):
        raise ValidationError("private sync config exclude_ids must be a list")

    excluded: set[str] = set()
    for item in raw_exclude:
        if not isinstance(item, str) or has_control_chars(item):
            raise ValidationError("invalid exclude_ids entry in private sync config")
        cleaned = item.strip().lower()
        if not cleaned or not SITE_ID_RE.fullmatch(cleaned):
            raise ValidationError("invalid exclude_ids identifier in private sync config")
        excluded.add(cleaned)
    return excluded


def _merge_override_entry(
    target: dict[str, dict[str, Any]],
    site_id: str,
    entry: dict[str, Any],
) -> None:
    if site_id not in target:
        target[site_id] = {
            "reason": str(entry.get("reason") or "").strip(),
            "cardigann_patch": dict(entry.get("cardigann_patch") or {}),
            "site_patch": dict(entry.get("site_patch") or {}),
        }
        return
    existing = target[site_id]
    if entry.get("cardigann_patch"):
        existing["cardigann_patch"] = deep_merge_dict(
            existing["cardigann_patch"], entry["cardigann_patch"]
        )
    if entry.get("site_patch"):
        existing["site_patch"] = deep_merge_dict(existing["site_patch"], entry["site_patch"])
    if entry.get("reason"):
        existing["reason"] = str(entry["reason"]).strip()


def load_private_overrides(overrides_dir: Path | None) -> dict[str, dict[str, Any]]:
    """Loads audited per-site overrides from a private-source `overrides/` directory.

    Supports both:
    - Multi-site override tables (`schema_version: 1`, `sites: { <id>: { cardigann_patch, site_patch } }`)
    - Single-site override YAML files (`<site_id>.yml`) with either structured
      `cardigann_patch`/`site_patch` keys or a plain key-level Cardigann deep-merge mapping.
    """
    if overrides_dir is None or not overrides_dir.is_dir():
        return {}

    root = overrides_dir.resolve()
    yaml_files = sorted(
        p
        for p in overrides_dir.rglob("*")
        if (p.is_file() or p.is_symlink())
        and not p.name.startswith(".")
        and p.suffix.lower() in (".yml", ".yaml")
    )

    merged: dict[str, dict[str, Any]] = {}
    for file_path in yaml_files:
        try:
            resolved = file_path.resolve(strict=True)
        except OSError as exc:
            raise ValidationError("private override file cannot be resolved") from exc
        if not resolved.is_relative_to(root):
            raise ValidationError("private override symlink escapes overrides directory")
        if not resolved.is_file():
            continue
        raw_bytes = resolved.read_bytes()
        if len(raw_bytes) > MAX_INPUT_FILE_BYTES:
            raise ValidationError("private override file exceeds maximum file size")
        try:
            text = raw_bytes.decode("utf-8")
            doc = safe_load_yaml(text)
        except (UnicodeDecodeError, yaml.YAMLError, SecurityRejectionError) as exc:
            raise ValidationError("invalid YAML in private overrides directory") from exc

        if doc is None:
            continue
        if not isinstance(doc, dict):
            raise ValidationError("private override YAML root must be a mapping")

        if scan_output_redlines(text, parsed_obj=doc):
            raise SecurityRejectionError("private override file failed redline scan")

        if "schema_version" in doc:
            try:
                table = load_site_overrides(resolved)
            except (ValidationError, SecurityRejectionError, ValueError) as exc:
                raise ValidationError("invalid multi-site private override table") from exc
            for sid, entry in table.items():
                _merge_override_entry(merged, sid, entry)
            continue

        sid = resolved.stem.strip().lower()
        if not SITE_ID_RE.fullmatch(sid):
            raise ValidationError("invalid per-site override filename in private overrides directory")

        keys = set(doc.keys())
        if keys.issubset(_STRUCTURED_OVERRIDE_KEYS):
            cardigann_patch = doc.get("cardigann_patch")
            site_patch = doc.get("site_patch")
            if cardigann_patch is not None:
                if not isinstance(cardigann_patch, dict):
                    raise ValidationError("private override cardigann_patch must be a mapping")
                try:
                    _audit_override_value(cardigann_patch, path_label="cardigann_patch")
                except SecurityRejectionError as exc:
                    raise SecurityRejectionError("private override cardigann_patch failed credential audit") from exc
            if site_patch is not None:
                if not isinstance(site_patch, dict):
                    raise ValidationError("private override site_patch must be a mapping")
                try:
                    _audit_override_value(site_patch, path_label="site_patch")
                except SecurityRejectionError as exc:
                    raise SecurityRejectionError("private override site_patch failed credential audit") from exc
            if not cardigann_patch and not site_patch:
                raise ValidationError("structured private override must declare cardigann_patch or site_patch")
            _merge_override_entry(
                merged,
                sid,
                {
                    "reason": str(doc.get("reason") or "").strip(),
                    "cardigann_patch": cardigann_patch or {},
                    "site_patch": site_patch or {},
                },
            )
        else:
            if not doc:
                continue
            try:
                _audit_override_value(doc, path_label="cardigann_patch")
            except SecurityRejectionError as exc:
                raise SecurityRejectionError("private override mapping failed credential audit") from exc
            _merge_override_entry(
                merged,
                sid,
                {
                    "reason": "",
                    "cardigann_patch": doc,
                    "site_patch": {},
                },
            )

    return merged


def parse_git_porcelain_paths(porcelain_output: str) -> list[str]:
    """Parses `git status --porcelain` lines into normalized POSIX relative paths."""
    paths: list[str] = []
    for raw_line in porcelain_output.splitlines():
        if not raw_line.strip():
            continue
        if len(raw_line) < 4:
            raise ValidationError("malformed git status porcelain line")
        body = raw_line[3:]
        parts = body.split(" -> ") if " -> " in body else [body]
        for part in parts:
            cleaned = part.strip()
            if len(cleaned) >= 2 and cleaned[0] == '"' and cleaned[-1] == '"':
                cleaned = cleaned[1:-1]
            cleaned = cleaned.replace("\\", "/")
            if cleaned.startswith("./"):
                cleaned = cleaned[2:]
            if not cleaned or cleaned.startswith("/") or ".." in cleaned.split("/"):
                raise ValidationError("unsafe path reported by git status")
            paths.append(cleaned)
    return sorted(set(paths))


def verify_sealed_sync_changed_paths(
    changed_paths: Iterable[str],
    *,
    allowed_paths: frozenset[str] = ALLOWED_SEALED_SYNC_CHANGED_PATHS,
) -> list[str]:
    """Enforces that only exact whitelisted sealed-pack outputs are modified before committing.

    Error messages intentionally omit disallowed filenames so leaked private `.yml` names
    cannot appear in public CI logs.
    """
    normalized: list[str] = []
    disallowed_count = 0
    contains_yaml = False
    contains_private_dir = False

    for raw in changed_paths:
        path = str(raw).strip().replace("\\", "/")
        if path.startswith("./"):
            path = path[2:]
        if not path:
            continue
        normalized.append(path)
        lower = path.lower()
        if path not in allowed_paths or lower.endswith((".yml", ".yaml")) or ".private-src" in lower:
            disallowed_count += 1
            if lower.endswith((".yml", ".yaml")):
                contains_yaml = True
            if ".private-src" in lower:
                contains_private_dir = True

    if disallowed_count > 0:
        raise ValidationError(
            "disallowed changed path(s) outside sealed-sync whitelist "
            f"(disallowed_count={disallowed_count}, contains_yaml={contains_yaml}, "
            f"contains_private_dir={contains_private_dir})"
        )
    return sorted(set(normalized))


def check_repo_sealed_sync_changed_paths(
    repo_root: Path,
    *,
    allowed_paths: frozenset[str] = ALLOWED_SEALED_SYNC_CHANGED_PATHS,
) -> list[str]:
    """Runs `git status --porcelain --untracked-files=all` and verifies all paths against the whitelist."""
    proc = subprocess.run(
        ["git", "-C", str(repo_root), "status", "--porcelain", "--untracked-files=all"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if proc.returncode != 0:
        raise ValidationError("failed to inspect git working tree status")
    paths = parse_git_porcelain_paths(proc.stdout)
    return verify_sealed_sync_changed_paths(paths, allowed_paths=allowed_paths)


def _read_optional_bytes(path: Path | None) -> bytes | None:
    if path is None or not path.is_file():
        return None
    return path.read_bytes()


def sync_private_source_to_sealed_pack(
    private_source_dir: Path,
    pack_dir: Path,
    dek_bytes: bytes,
    *,
    key_id: str = DEFAULT_SEALED_KEY_ID,
    manifest_file: str = SEALED_PACK_DEFAULT_MANIFEST_FILE,
    plugin_manifest_path: Path | None = None,
    format_hint: str = "cardigann",
    compact: bool = True,
    force: bool = False,
    skip_invalid_sources: bool = False,
    allow_test_invalid: bool = False,
    enforce_site_limit: bool = True,
) -> PrivateSealedSyncResult:
    """Synchronizes staged private `sites/` + `overrides/` + `config.json` into `sealed-rules.v1.bin`.

    Strictly ignores `incoming/`, `archive/`, and any sibling directories outside `sites/` and `overrides/`.
    Filters out `config.json` `exclude_ids` and any site whose ID or normalized primary/mirror domain
    is already covered by the public plaintext `site-pack.v1.json`.
    Compares `plaintext_sha256` before encrypting so identical plaintext never re-encrypts or churns files.
    """
    dek = validate_dek(dek_bytes)
    if not private_source_dir.is_dir():
        raise ValidationError("private source directory does not exist")

    sites_dir = private_source_dir / DEFAULT_PRIVATE_SITES_SUBDIR
    if not sites_dir.is_dir():
        raise ValidationError("private source directory is missing required sites/ subdirectory")

    overrides_dir = private_source_dir / DEFAULT_PRIVATE_OVERRIDES_SUBDIR
    config_path = private_source_dir / DEFAULT_PRIVATE_CONFIG_FILENAME

    exclude_ids = load_private_sync_config(config_path)
    private_overrides = load_private_overrides(overrides_dir if overrides_dir.is_dir() else None)

    catalog_path = pack_dir / "site-pack.v1.json"
    manifest_path = pack_dir / "site-pack.manifest.json"
    if not catalog_path.is_file() or not manifest_path.is_file():
        raise ValidationError("pack directory missing site-pack.v1.json or site-pack.manifest.json")

    catalog_bytes = catalog_path.read_bytes()
    manifest_bytes = manifest_path.read_bytes()
    catalog = json.loads(catalog_bytes.decode("utf-8"))
    manifest = json.loads(manifest_bytes.decode("utf-8"))
    validate_manifest(
        manifest,
        catalog_bytes,
        catalog,
        allow_test_invalid=allow_test_invalid,
        enforce_site_limit=enforce_site_limit,
    )
    public_ids, public_hosts = collect_catalog_public_keys(
        catalog, allow_test_invalid=allow_test_invalid
    )

    raw_items = _iter_source_entries(sites_dir)
    source_total = len(raw_items)
    excluded_by_config = 0
    conversion_failed = 0
    conversion_rejected_security = 0
    overrides_applied_count = 0
    converted_sites: list[dict[str, Any]] = []

    for rel, file_path, entry, err_status, _err_msg in raw_items:
        stem_id = file_path.stem.strip().lower()
        entry_id = (
            str(entry.get("id") or "").strip().lower()
            if isinstance(entry, dict) and entry.get("id") is not None
            else ""
        )
        candidate_id = entry_id or stem_id

        if candidate_id in exclude_ids or stem_id in exclude_ids:
            excluded_by_config += 1
            continue

        if err_status is not None:
            if err_status == "rejected_security":
                conversion_rejected_security += 1
            else:
                conversion_failed += 1
            continue

        fmt = format_hint
        if fmt == "auto":
            fmt = "compat-site-schema" if is_compat_site_doc(entry) else "cardigann"

        if fmt in ("compat-site-schema", "external-site-json"):
            res = convert_compat_site(entry, source_file=rel, allow_test_invalid=allow_test_invalid)
            override_entry = private_overrides.get(res.site_id) or private_overrides.get(stem_id)
            if res.site is not None and override_entry is not None:
                try:
                    res.site, site_patched = apply_site_definition_override(
                        res.site, override_entry, allow_test_invalid=allow_test_invalid
                    )
                    res.override_applied = site_patched
                except (ValidationError, SecurityRejectionError) as exc:
                    res.site = None
                    res.status = "rejected_security" if isinstance(exc, SecurityRejectionError) else "failed"
        else:
            override_entry = private_overrides.get(candidate_id) or private_overrides.get(stem_id)
            patched_entry = entry
            cardigann_patched = False
            if isinstance(entry, dict) and override_entry is not None:
                patched_entry, cardigann_patched = apply_cardigann_override(entry, override_entry)

            res = convert_cardigann_site(
                patched_entry, source_file=rel, allow_test_invalid=allow_test_invalid
            )
            site_patched = False
            if res.site is not None and override_entry is not None:
                try:
                    res.site, site_patched = apply_site_definition_override(
                        res.site, override_entry, allow_test_invalid=allow_test_invalid
                    )
                except (ValidationError, SecurityRejectionError) as exc:
                    res.site = None
                    res.status = "rejected_security" if isinstance(exc, SecurityRejectionError) else "failed"
            res.override_applied = cardigann_patched or site_patched

        if res.site is None:
            if res.status == "rejected_security":
                conversion_rejected_security += 1
            else:
                conversion_failed += 1
            continue

        if res.site["id"].strip().lower() in exclude_ids:
            excluded_by_config += 1
            continue

        if res.override_applied:
            overrides_applied_count += 1
        converted_sites.append(res.site)

    if not skip_invalid_sources and (conversion_failed > 0 or conversion_rejected_security > 0):
        raise ValidationError(
            "private sealed source conversion rejected: "
            f"failed={conversion_failed}, rejected_security={conversion_rejected_security}"
        )

    seen_private_ids: set[str] = set()
    filtered_sites: list[dict[str, Any]] = []
    skipped_public_id_overlap = 0
    skipped_public_domain_overlap = 0

    for site in converted_sites:
        try:
            validate_site_definition(site, allow_test_invalid=allow_test_invalid)
        except ValidationError as exc:
            raise ValidationError("converted private site failed SiteDefinition validation") from exc

        sid = site["id"].strip().lower()
        if sid in seen_private_ids:
            raise ValidationError("duplicate site id detected in private sealed source")
        seen_private_ids.add(sid)

        if sid in public_ids:
            skipped_public_id_overlap += 1
            continue

        site_hosts = {normalize_overlap_host(site["domain"], allow_test_invalid=allow_test_invalid)}
        for mirror in site.get("ext_domains") or []:
            site_hosts.add(normalize_overlap_host(mirror, allow_test_invalid=allow_test_invalid))
        if site_hosts & public_hosts:
            skipped_public_domain_overlap += 1
            continue

        filtered_sites.append(site)

    existing_sealed_meta = manifest.get("sealed_pack")
    if not filtered_sites and existing_sealed_meta is None:
        egress_count: int | None = None
        if plugin_manifest_path is not None and plugin_manifest_path.is_file():
            pm = json.loads(plugin_manifest_path.read_text(encoding="utf-8"))
            egress_count = len(pm.get("egress_allowlist", []))
        return PrivateSealedSyncResult(
            source_total=source_total,
            excluded_by_config=excluded_by_config,
            converted_valid=len(converted_sites),
            conversion_failed=conversion_failed,
            conversion_rejected_security=conversion_rejected_security,
            overrides_applied_count=overrides_applied_count,
            skipped_public_id_overlap=skipped_public_id_overlap,
            skipped_public_domain_overlap=skipped_public_domain_overlap,
            sealed_site_count=0,
            key_id=key_id,
            plaintext_sha256=None,
            binary_sha256=None,
            byte_length=None,
            skipped_reencryption=True,
            no_op_empty_initial=True,
            changed=False,
            egress_domains_count=egress_count,
            commit_message=None,
        )

    dest_path = resolve_sealed_pack_path(pack_dir, manifest_file, require_exists=False)
    before_bin = _read_optional_bytes(dest_path)
    before_manifest = _read_optional_bytes(manifest_path)
    before_plugin_manifest = _read_optional_bytes(plugin_manifest_path)

    build_res = write_sealed_pack_to_dir(
        filtered_sites,
        pack_dir,
        dek,
        key_id=key_id,
        manifest_file=manifest_file,
        compact=compact,
        force=force,
        plugin_manifest_path=plugin_manifest_path,
        allow_test_invalid=allow_test_invalid,
        enforce_site_limit=enforce_site_limit,
    )

    after_bin = _read_optional_bytes(dest_path)
    after_manifest = _read_optional_bytes(manifest_path)
    after_plugin_manifest = _read_optional_bytes(plugin_manifest_path)

    changed = (
        before_bin != after_bin
        or before_manifest != after_manifest
        or before_plugin_manifest != after_plugin_manifest
    )

    egress_domains_count: int | None = None
    if plugin_manifest_path is not None and plugin_manifest_path.is_file():
        pm = json.loads(plugin_manifest_path.read_text(encoding="utf-8"))
        egress_domains_count = len(pm.get("egress_allowlist", []))

    commit_message = format_sealed_sync_commit_message(build_res.site_count) if changed else None

    return PrivateSealedSyncResult(
        source_total=source_total,
        excluded_by_config=excluded_by_config,
        converted_valid=len(converted_sites),
        conversion_failed=conversion_failed,
        conversion_rejected_security=conversion_rejected_security,
        overrides_applied_count=overrides_applied_count,
        skipped_public_id_overlap=skipped_public_id_overlap,
        skipped_public_domain_overlap=skipped_public_domain_overlap,
        sealed_site_count=build_res.site_count,
        key_id=build_res.key_id,
        plaintext_sha256=build_res.plaintext_sha256,
        binary_sha256=build_res.metadata["sha256"],
        byte_length=build_res.metadata["byte_length"],
        skipped_reencryption=build_res.skipped_reencryption,
        no_op_empty_initial=False,
        changed=changed,
        egress_domains_count=egress_domains_count,
        commit_message=commit_message,
    )
