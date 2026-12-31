"""Minimal local per-site declarative overrides layered on top of upstream Jackett Cardigann YAML."""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

from landrive_pt_sites.models import SITE_ID_RE, ValidationError, validate_site_definition
from landrive_pt_sites.security import (
    SecurityRejectionError,
    contains_credential_literal,
    is_credential_param_name,
    safe_load_yaml,
    scan_output_redlines,
)

DEFAULT_OVERRIDES_RELATIVE_PATH = Path("overrides/site-overrides.yml")
_ALLOWED_SITE_OVERRIDE_KEYS = frozenset({"reason", "cardigann_patch", "site_patch"})


def resolve_default_overrides_path() -> Path | None:
    """Finds the default local `overrides/site-overrides.yml` if present."""
    cwd_candidate = Path.cwd() / DEFAULT_OVERRIDES_RELATIVE_PATH
    if cwd_candidate.is_file():
        return cwd_candidate
    repo_candidate = Path(__file__).resolve().parents[2] / DEFAULT_OVERRIDES_RELATIVE_PATH
    if repo_candidate.is_file():
        return repo_candidate
    return None


def _audit_override_value(obj: Any, *, path_label: str) -> None:
    """Recursively verifies an override patch contains no credential keys or literals."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            ks = str(k)
            if is_credential_param_name(ks):
                raise SecurityRejectionError(f"credential key '{ks}' forbidden in overrides ({path_label})")
            _audit_override_value(v, path_label=f"{path_label}.{ks}")
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _audit_override_value(item, path_label=f"{path_label}[{idx}]")
    elif isinstance(obj, str):
        if contains_credential_literal(obj):
            raise SecurityRejectionError(f"credential literal forbidden in overrides ({path_label})")


def load_site_overrides(path: Path) -> dict[str, dict[str, Any]]:
    """Loads and validates a minimal per-site YAML overrides table (fail-closed)."""
    if not path.is_file():
        raise ValueError(f"overrides file does not exist: {path}")
    text = path.read_text(encoding="utf-8")
    doc = safe_load_yaml(text)
    if not isinstance(doc, dict):
        raise ValidationError("overrides root must be a YAML mapping")
    if doc.get("schema_version") != 1:
        raise ValidationError(f"unsupported overrides schema_version: {doc.get('schema_version')}")
    unknown_root = set(doc.keys()) - {"schema_version", "sites"}
    if unknown_root:
        raise ValidationError(f"unexpected keys in overrides root: {sorted(unknown_root)}")

    redline_hits = scan_output_redlines(text, parsed_obj=doc)
    if redline_hits:
        raise SecurityRejectionError(f"overrides file failed redline scan: {', '.join(redline_hits)}")

    raw_sites = doc.get("sites")
    if raw_sites is None:
        return {}
    if not isinstance(raw_sites, dict):
        raise ValidationError("overrides.sites must be a mapping")

    normalized: dict[str, dict[str, Any]] = {}
    for raw_sid, entry in raw_sites.items():
        sid = str(raw_sid).strip().lower()
        if not SITE_ID_RE.match(sid):
            raise ValidationError(f"invalid site id '{raw_sid}' in overrides")
        if not isinstance(entry, dict):
            raise ValidationError(f"override entry for '{sid}' must be a mapping")
        unknown_entry = set(entry.keys()) - _ALLOWED_SITE_OVERRIDE_KEYS
        if unknown_entry:
            raise ValidationError(f"override entry '{sid}' has unexpected keys: {sorted(unknown_entry)}")

        cardigann_patch = entry.get("cardigann_patch")
        site_patch = entry.get("site_patch")
        if cardigann_patch is not None:
            if not isinstance(cardigann_patch, dict):
                raise ValidationError(f"override '{sid}'.cardigann_patch must be a mapping")
            _audit_override_value(cardigann_patch, path_label=f"{sid}.cardigann_patch")
        if site_patch is not None:
            if not isinstance(site_patch, dict):
                raise ValidationError(f"override '{sid}'.site_patch must be a mapping")
            _audit_override_value(site_patch, path_label=f"{sid}.site_patch")
        if not cardigann_patch and not site_patch:
            raise ValidationError(f"override '{sid}' must declare cardigann_patch or site_patch")

        normalized[sid] = {
            "reason": str(entry.get("reason") or "").strip(),
            "cardigann_patch": copy.deepcopy(cardigann_patch) if cardigann_patch else {},
            "site_patch": copy.deepcopy(site_patch) if site_patch else {},
        }
    return normalized


def deep_merge_dict(base: dict[str, Any], patch: dict[str, Any]) -> dict[str, Any]:
    """Returns a deep-merged copy of `base` with nested mappings from `patch` layered on top."""
    merged = copy.deepcopy(base)
    for k, v in patch.items():
        if isinstance(v, dict) and isinstance(merged.get(k), dict):
            merged[k] = deep_merge_dict(merged[k], v)
        else:
            merged[k] = copy.deepcopy(v)
    return merged


def apply_cardigann_override(
    doc: dict[str, Any],
    override_entry: dict[str, Any] | None,
) -> tuple[dict[str, Any], bool]:
    """Applies an optional `cardigann_patch` onto a raw Jackett Cardigann YAML document."""
    if not override_entry:
        return doc, False
    patch = override_entry.get("cardigann_patch")
    if not isinstance(patch, dict) or not patch:
        return doc, False
    return deep_merge_dict(doc, patch), True


def apply_site_definition_override(
    site_def: dict[str, Any],
    override_entry: dict[str, Any] | None,
    *,
    allow_test_invalid: bool = False,
) -> tuple[dict[str, Any], bool]:
    """Applies an optional `site_patch` onto a converted `SiteDefinition` and re-validates fail-closed."""
    if not override_entry:
        return site_def, False
    patch = override_entry.get("site_patch")
    if not isinstance(patch, dict) or not patch:
        return site_def, False
    merged = deep_merge_dict(site_def, patch)
    validate_site_definition(merged, allow_test_invalid=allow_test_invalid)
    return merged, True
