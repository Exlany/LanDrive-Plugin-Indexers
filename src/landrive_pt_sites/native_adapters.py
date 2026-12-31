"""Deterministic declarative sites.v1.json validator and native plugin manifest/schema synchronizer.

Reads ``plugins/pt-api-adapters/sites.v1.json`` as the single source of truth, validates it
against ``plugins/pt-api-adapters/schemas/sites.v1.schema.json`` and LanDrive zero-trust
invariants, derives per-package ``egress_allowlist`` entries (strictly obeying
``manifest_version = 1`` and the ``<= 8`` host cap), synchronizes package schema site enums,
and optionally stamps/verifies release binary SHA-256 digests.
"""

from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any

from landrive_pt_sites.artifacts import (
    build_targets_list,
    parse_json_object,
    parse_target_spec,
    read_bounded,
    verify_targets,
)
from landrive_pt_sites.models import (
    MAX_NATIVE_EGRESS_ALLOWLIST_ENTRIES,
    PLUGIN_MANIFEST_VERSION,
    ValidationError,
    validate_plugin_manifest,
)
from landrive_pt_sites.security import (
    SecurityRejectionError,
    contains_credential_literal,
    has_control_chars,
    is_credential_param_name,
    normalize_public_domain,
    sanitize_relative_path,
    scan_output_redlines,
)

SITES_SCHEMA_VERSION = 1
SITES_CATALOG_KIND = "pt-api-adapters-sites@1"
MAX_SITES_CONFIG_BYTES = 256 * 1024

CORE_PLUGIN_ID = "org.exlany.pt-api-adapters"
EXT_PLUGIN_ID = "org.exlany.pt-api-adapters-ext"
VALID_PACKAGE_IDS = frozenset({CORE_PLUGIN_ID, EXT_PLUGIN_ID})

DEFAULT_SITES_REL_PATH = Path("plugins/pt-api-adapters/sites.v1.json")
DEFAULT_SITES_SCHEMA_REL_PATH = Path("plugins/pt-api-adapters/schemas/sites.v1.schema.json")
DEFAULT_PACKAGE_REL_DIRS: dict[str, Path] = {
    CORE_PLUGIN_ID: Path("plugins/pt-api-adapters"),
    EXT_PLUGIN_ID: Path("plugins/pt-api-adapters-ext"),
}

VALID_PROTOCOL_FAMILIES = frozenset({
    "mteam_v2",
    "tnode_json",
    "nexusphp_json",
    "nexusphp_html_specialized",
    "torrentleech_json",
    "milkie_v1",
})
AUTH_REQUIREMENTS = {
    "api_key_header": "api_key",
    "bearer_or_api_key": "token_or_api_key",
    "cookie_only": "cookie",
    "api_key_or_cookie": "cookie_or_api_key",
    "bearer_or_cookie": "cookie_or_token",
}
VALID_HTML_VARIANTS = frozenset({"haidan_grouped", "hdwing_list", "nexusphp_table"})
TRANSPORT_HEADERS = frozenset({
    "accept-encoding",
    "connection",
    "content-length",
    "expect",
    "host",
    "keep-alive",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
})
FORBIDDEN_STATIC_HEADERS = TRANSPORT_HEADERS | {
    "authorization",
    "cookie",
    "x-api-key",
    "x-csrf-token",
    "x-milkie-auth",
}
RESERVED_AUTH_HEADERS = TRANSPORT_HEADERS | {"cookie", "authorization", "user-agent", "accept", "content-type"}
SITE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9-]{1,64}$")
PARAM_NAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$")


def _validate_https_origin(site_id: str, field: str, raw: Any) -> str:
    if not isinstance(raw, str) or not raw or len(raw) > 264 or has_control_chars(raw):
        raise ValidationError(f"site '{site_id}': invalid {field}")
    try:
        host = normalize_public_domain(raw, allow_test_invalid=False)
    except SecurityRejectionError as exc:
        raise ValidationError(f"site '{site_id}': {field} {exc}") from exc
    if raw != f"https://{host}":
        raise ValidationError(f"site '{site_id}': {field} must be a bare HTTPS origin")
    return host


def validate_sites_catalog(
    catalog: Any,
    *,
    raw_text: str | None = None,
    schema_path: Path | None = None,
) -> dict[str, Any]:
    """Validates a parsed ``sites.v1.json`` catalog against JSON Schema, SSRF, and redline rules."""
    if not isinstance(catalog, dict):
        raise ValidationError("sites catalog must be a JSON object")

    serialized = raw_text if raw_text is not None else json.dumps(catalog, ensure_ascii=False)
    if len(serialized.encode("utf-8")) > MAX_SITES_CONFIG_BYTES:
        raise ValidationError(f"sites catalog exceeds {MAX_SITES_CONFIG_BYTES} bytes")

    redline_hits = scan_output_redlines(serialized, parsed_obj=catalog)
    if redline_hits:
        raise ValidationError(f"sites catalog redline violations: {redline_hits}")

    if schema_path is not None:
        try:
            import jsonschema
        except ImportError as exc:
            raise ValidationError("install locked development dependencies for schema checks") from exc
        schema = parse_json_object(read_bounded(schema_path, MAX_SITES_CONFIG_BYTES))
        validator = jsonschema.Draft202012Validator(schema)
        first = next(validator.iter_errors(catalog), None)
        if first:
            loc = ".".join(str(p) for p in first.path) or "<root>"
            raise ValidationError(f"sites.v1.schema.json mismatch at {loc}: {first.validator}")

    if set(catalog.keys()) != {"schema_version", "catalog_kind", "sites"}:
        raise ValidationError("sites catalog must contain exact keys schema_version, catalog_kind, sites")
    sv = catalog.get("schema_version")
    if type(sv) is not int or sv != SITES_SCHEMA_VERSION:
        raise ValidationError(f"unsupported schema_version: {sv!r}")
    if catalog.get("catalog_kind") != SITES_CATALOG_KIND:
        raise ValidationError(f"unsupported catalog_kind: {catalog.get('catalog_kind')!r}")

    sites = catalog.get("sites")
    if not isinstance(sites, list) or not (1 <= len(sites) <= 64):
        raise ValidationError("sites must be a non-empty list with at most 64 entries")

    seen_ids: set[str] = set()
    prev_id: str | None = None
    pkg_hosts: dict[str, set[str]] = {pkg: set() for pkg in VALID_PACKAGE_IDS}

    for entry in sites:
        if not isinstance(entry, dict):
            raise ValidationError("site entry must be an object")
        site_id = entry.get("site_id")
        if not isinstance(site_id, str) or not SITE_ID_RE.fullmatch(site_id):
            raise ValidationError(f"invalid site_id: {site_id!r}")
        if site_id in seen_ids:
            raise ValidationError(f"duplicate site_id '{site_id}'")
        if prev_id is not None and prev_id >= site_id:
            raise ValidationError(f"sites must be strictly sorted by site_id near '{site_id}'")
        seen_ids.add(site_id)
        prev_id = site_id

        display_name = entry.get("display_name")
        if (
            not isinstance(display_name, str)
            or not display_name
            or len(display_name) > 128
            or display_name.strip() != display_name
            or has_control_chars(display_name)
        ):
            raise ValidationError(f"site '{site_id}': invalid display_name")

        package_id = entry.get("package_id")
        if package_id not in VALID_PACKAGE_IDS:
            raise ValidationError(f"site '{site_id}': unsupported package_id {package_id!r}")

        protocol_family = entry.get("protocol_family")
        if protocol_family not in VALID_PROTOCOL_FAMILIES:
            raise ValidationError(f"site '{site_id}': unsupported protocol_family {protocol_family!r}")

        api_host = _validate_https_origin(site_id, "api_base_url", entry.get("api_base_url"))
        _validate_https_origin(site_id, "web_base_url", entry.get("web_base_url"))

        alt_domains = entry.get("alternate_domains")
        if not isinstance(alt_domains, list) or len(alt_domains) > 16:
            raise ValidationError(f"site '{site_id}': invalid alternate_domains")
        seen_alts: set[str] = set()
        for alt in alt_domains:
            try:
                norm_alt = normalize_public_domain(alt, allow_test_invalid=False)
            except SecurityRejectionError as exc:
                raise ValidationError(f"site '{site_id}': alternate_domains {exc}") from exc
            if norm_alt != alt or norm_alt in seen_alts:
                raise ValidationError(f"site '{site_id}': invalid or duplicate alternate domain {alt!r}")
            seen_alts.add(norm_alt)

        endpoints = entry.get("endpoints")
        if not isinstance(endpoints, dict):
            raise ValidationError(f"site '{site_id}': endpoints must be an object")
        if endpoints.get("search_method") not in ("GET", "POST"):
            raise ValidationError(f"site '{site_id}': invalid endpoints.search_method")
        for path_key in ("search_path", "details_path_template", "download_path_template"):
            raw_path = endpoints.get(path_key)
            if not isinstance(raw_path, str) or not raw_path.startswith("/"):
                raise ValidationError(f"site '{site_id}': endpoints.{path_key} must start with '/'")
            if path_key == "search_path" and ("?" in raw_path or "#" in raw_path):
                raise ValidationError(f"site '{site_id}': endpoints.search_path must not contain '?' or '#'")
            if path_key == "download_path_template" and "#" in raw_path:
                raise ValidationError(f"site '{site_id}': endpoints.download_path_template must not contain '#'")
            try:
                sanitize_relative_path(raw_path)
            except SecurityRejectionError as exc:
                raise ValidationError(f"site '{site_id}': endpoints.{path_key} {exc}") from exc
        for key in ("details_path_template", "download_path_template"):
            if endpoints[key].count("{id}") != 1:
                raise ValidationError(f"site '{site_id}': {key} requires exactly one id placeholder")
        if endpoints["download_path_template"].count("{filename}") > 1:
            raise ValidationError(f"site '{site_id}': repeated filename placeholder")

        qp = endpoints.get("query_params")
        if not isinstance(qp, dict):
            raise ValidationError(f"site '{site_id}': endpoints.query_params must be an object")
        for req_param in ("keyword", "page"):
            pv = qp.get(req_param)
            if (
                not isinstance(pv, str)
                or not PARAM_NAME_RE.fullmatch(pv)
                or is_credential_param_name(pv)
            ):
                raise ValidationError(f"site '{site_id}': invalid query_params.{req_param}")
        pib = qp.get("page_index_base")
        if type(pib) is not int or pib not in (0, 1):
            raise ValidationError(f"site '{site_id}': query_params.page_index_base must be 0 or 1")
        for opt_param in ("imdb", "tmdb", "limit", "category", "sort", "search_area_param"):
            pv = qp.get(opt_param)
            if pv is not None and (
                not isinstance(pv, str)
                or not PARAM_NAME_RE.fullmatch(pv)
                or is_credential_param_name(pv)
            ):
                raise ValidationError(f"site '{site_id}': invalid query_params.{opt_param}")
        static_params = qp.get("static_params", {})
        if not isinstance(static_params, dict) or len(static_params) > 16:
            raise ValidationError(f"site '{site_id}': invalid query_params.static_params")
        for spk, spv in static_params.items():
            if (
                not isinstance(spk, str)
                or not PARAM_NAME_RE.fullmatch(spk)
                or is_credential_param_name(spk)
                or not isinstance(spv, str)
                or contains_credential_literal(spv)
            ):
                raise ValidationError(f"site '{site_id}': invalid static_params entry '{spk}'")

        variant = endpoints.get("html_parser_variant")
        if protocol_family == "nexusphp_html_specialized":
            if variant not in VALID_HTML_VARIANTS:
                raise ValidationError(
                    f"site '{site_id}': nexusphp_html_specialized requires valid html_parser_variant"
                )
        elif variant is not None and variant not in VALID_HTML_VARIANTS:
            raise ValidationError(f"site '{site_id}': invalid html_parser_variant {variant!r}")

        auth = entry.get("auth")
        if not isinstance(auth, dict):
            raise ValidationError(f"site '{site_id}': auth must be an object")
        expected_slot = f"pt.{site_id}.credentials"
        if auth.get("slot") != expected_slot:
            raise ValidationError(f"site '{site_id}': auth.slot must be '{expected_slot}'")
        auth_mode = auth.get("mode")
        if not isinstance(auth_mode, str) or auth_mode not in AUTH_REQUIREMENTS:
            raise ValidationError(f"site '{site_id}': invalid auth.mode")
        if auth.get("requirement") != AUTH_REQUIREMENTS[auth_mode]:
            raise ValidationError(f"site '{site_id}': auth.mode and auth.requirement disagree")
        api_key_hdr = auth.get("api_key_header")
        if auth_mode in ("api_key_header", "api_key_or_cookie") and not api_key_hdr:
            raise ValidationError(f"site '{site_id}': auth.mode '{auth_mode}' requires api_key_header")
        auth_headers_lower: set[str] = set()
        for hdr_field in ("api_key_header", "csrf_header"):
            hv = auth.get(hdr_field)
            if hv is None:
                continue
            if (
                not isinstance(hv, str)
                or not HEADER_NAME_RE.fullmatch(hv)
                or hv.lower() in RESERVED_AUTH_HEADERS
                or hv.lower() in auth_headers_lower
            ):
                raise ValidationError(f"site '{site_id}': invalid auth.{hdr_field}")
            auth_headers_lower.add(hv.lower())

        headers = entry.get("headers")
        if not isinstance(headers, dict) or len(headers) > 16:
            raise ValidationError(f"site '{site_id}': invalid headers")
        seen_headers_lower: set[str] = set()
        for hk, hv in headers.items():
            if not isinstance(hk, str) or not HEADER_NAME_RE.fullmatch(hk):
                raise ValidationError(f"site '{site_id}': invalid static header name {hk!r}")
            hk_lower = hk.lower()
            if hk_lower in seen_headers_lower:
                raise ValidationError(f"site '{site_id}': duplicate static header '{hk}'")
            seen_headers_lower.add(hk_lower)
            if hk_lower in FORBIDDEN_STATIC_HEADERS:
                raise ValidationError(f"site '{site_id}': header '{hk}' forbidden in static headers")
            if hk_lower in auth_headers_lower:
                raise ValidationError(
                    f"site '{site_id}': static header '{hk}' collides with auth header"
                )
            if not isinstance(hv, str) or not hv or len(hv) > 256 or has_control_chars(hv):
                raise ValidationError(f"site '{site_id}': invalid static header value for '{hk}'")

        cat_map = entry.get("category_map")
        if not isinstance(cat_map, dict) or set(cat_map.keys()) != {"all", "movie", "tv", "music"}:
            raise ValidationError(f"site '{site_id}': category_map must define all, movie, tv, music")
        for ck, cv in cat_map.items():
            if not isinstance(cv, str) or len(cv) > 128 or has_control_chars(cv):
                raise ValidationError(f"site '{site_id}': invalid category_map.{ck}")

        sort_map = entry.get("sort_map")
        if not isinstance(sort_map, dict) or len(sort_map) > 16:
            raise ValidationError(f"site '{site_id}': invalid sort_map")
        for sk, sv in sort_map.items():
            if (
                not isinstance(sk, str)
                or not sk
                or len(sk) > 64
                or not isinstance(sv, str)
                or not sv
                or len(sv) > 64
                or has_control_chars(sk)
                or has_control_chars(sv)
            ):
                raise ValidationError(f"site '{site_id}': invalid sort_map entry {sk!r}")

        rl = entry.get("rate_limit")
        if not isinstance(rl, dict) or set(rl.keys()) != {
            "min_interval_ms",
            "base_cooldown_secs",
            "max_cooldown_secs",
        }:
            raise ValidationError(f"site '{site_id}': invalid rate_limit object")
        for rl_key in ("min_interval_ms", "base_cooldown_secs", "max_cooldown_secs"):
            val = rl[rl_key]
            if isinstance(val, bool) or not isinstance(val, int):
                raise ValidationError(f"site '{site_id}': rate_limit.{rl_key} must be an integer")
        if not (500 <= rl["min_interval_ms"] <= 60_000):
            raise ValidationError(f"site '{site_id}': rate_limit.min_interval_ms out of bounds")
        if not (1 <= rl["base_cooldown_secs"] <= 300) or not (1 <= rl["max_cooldown_secs"] <= 300):
            raise ValidationError(f"site '{site_id}': rate_limit cooldown out of bounds")
        if rl["base_cooldown_secs"] > rl["max_cooldown_secs"]:
            raise ValidationError(f"site '{site_id}': base_cooldown_secs exceeds max_cooldown_secs")

        pkg_hosts[package_id].add(api_host)

    for pkg_id, hosts in pkg_hosts.items():
        if len(hosts) > MAX_NATIVE_EGRESS_ALLOWLIST_ENTRIES:
            raise ValidationError(
                f"package '{pkg_id}' has {len(hosts)} egress hosts, exceeding host cap "
                f"{MAX_NATIVE_EGRESS_ALLOWLIST_ENTRIES}"
            )

    return catalog


def load_and_validate_sites_catalog(
    sites_path: Path,
    *,
    schema_path: Path | None = None,
) -> dict[str, Any]:
    """Reads and validates ``sites.v1.json`` from disk."""
    raw_bytes = read_bounded(sites_path, MAX_SITES_CONFIG_BYTES)
    raw_text = raw_bytes.decode("utf-8")
    catalog = parse_json_object(raw_bytes)
    return validate_sites_catalog(catalog, raw_text=raw_text, schema_path=schema_path)


def derive_package_egress_allowlist(
    catalog: dict[str, Any],
    package_id: str,
) -> list[dict[str, object]]:
    """Derives the canonical sorted ``egress_allowlist`` entries for ``package_id``."""
    if package_id not in VALID_PACKAGE_IDS:
        raise ValidationError(f"unsupported package_id '{package_id}'")
    hosts: set[str] = set()
    for site in catalog["sites"]:
        if site["package_id"] == package_id:
            hosts.add(normalize_public_domain(site["api_base_url"], allow_test_invalid=False))
    if not hosts:
        raise ValidationError(f"package '{package_id}' has zero sites in sites catalog")
    if len(hosts) > MAX_NATIVE_EGRESS_ALLOWLIST_ENTRIES:
        raise ValidationError(
            f"package '{package_id}' derived {len(hosts)} egress hosts, exceeding host cap "
            f"{MAX_NATIVE_EGRESS_ALLOWLIST_ENTRIES}"
        )
    return [
        {"domain": host, "port": 443, "purpose": "search_and_fetch"}
        for host in sorted(hosts)
    ]


def derive_package_site_ids(catalog: dict[str, Any], package_id: str) -> list[str]:
    """Derives the canonical sorted ``site_id`` list belonging to ``package_id``."""
    if package_id not in VALID_PACKAGE_IDS:
        raise ValidationError(f"unsupported package_id '{package_id}'")
    return sorted(site["site_id"] for site in catalog["sites"] if site["package_id"] == package_id)


def _write_json_if_changed(path: Path, doc: dict[str, Any]) -> bool:
    rendered = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
    if path.is_file() and path.read_text(encoding="utf-8") == rendered:
        return False
    path.write_text(rendered, encoding="utf-8", newline="\n")
    return True


def sync_package_manifest_and_schemas(
    catalog: dict[str, Any],
    package_id: str,
    package_dir: Path,
    *,
    target_specs: list[tuple[str, str, Path]] | None = None,
) -> list[Path]:
    """Updates ``landrive.plugin.json`` egress_allowlist (and optional target digests) plus site enums."""
    manifest_path = package_dir / "landrive.plugin.json"
    manifest = parse_json_object(read_bounded(manifest_path, MAX_SITES_CONFIG_BYTES))
    if manifest.get("manifest_version") != PLUGIN_MANIFEST_VERSION:
        raise ValidationError(f"{manifest_path}: manifest_version must remain {PLUGIN_MANIFEST_VERSION}")
    if manifest.get("plugin_id") != package_id:
        raise ValidationError(f"{manifest_path}: plugin_id mismatch (expected {package_id!r})")

    manifest["egress_allowlist"] = derive_package_egress_allowlist(catalog, package_id)
    if target_specs:
        manifest["runtime"]["targets"] = build_targets_list(target_specs)
    validate_plugin_manifest(manifest)

    changed: list[Path] = []
    if _write_json_if_changed(manifest_path, manifest):
        changed.append(manifest_path)

    site_ids = derive_package_site_ids(catalog, package_id)
    cfg_schema_path = package_dir / "schemas" / "config.schema.json"
    if cfg_schema_path.is_file():
        cfg_schema = parse_json_object(read_bounded(cfg_schema_path, MAX_SITES_CONFIG_BYTES))
        enabled_prop = cfg_schema.get("properties", {}).get("enabled_site_ids")
        if isinstance(enabled_prop, dict) and isinstance(enabled_prop.get("items"), dict):
            enabled_prop["maxItems"] = len(site_ids)
            enabled_prop["items"]["enum"] = site_ids
            if _write_json_if_changed(cfg_schema_path, cfg_schema):
                changed.append(cfg_schema_path)

    in_schema_path = package_dir / "schemas" / "subscription-backend.input.schema.json"
    if in_schema_path.is_file():
        in_schema = parse_json_object(read_bounded(in_schema_path, MAX_SITES_CONFIG_BYTES))
        site_prop = in_schema.get("properties", {}).get("site_id")
        if isinstance(site_prop, dict):
            site_prop["enum"] = site_ids
            if _write_json_if_changed(in_schema_path, in_schema):
                changed.append(in_schema_path)

    return changed


def verify_package_manifest_and_schemas(
    catalog: dict[str, Any],
    package_id: str,
    package_dir: Path,
    *,
    target_specs: list[tuple[str, str, Path]] | None = None,
) -> list[str]:
    """Verifies zero drift between ``sites.v1.json``, plugin manifest, schemas, and optional binaries."""
    errors: list[str] = []
    manifest_path = package_dir / "landrive.plugin.json"
    if not manifest_path.is_file():
        return [f"missing manifest: {manifest_path}"]

    manifest = parse_json_object(read_bounded(manifest_path, MAX_SITES_CONFIG_BYTES))
    if manifest.get("plugin_id") != package_id:
        errors.append(f"{manifest_path}: plugin_id={manifest.get('plugin_id')!r} (expected {package_id!r})")

    try:
        validate_plugin_manifest(manifest)
    except ValidationError as exc:
        return [*errors, f"{manifest_path}: {exc}"]
    if manifest["runtime"]["kind"] != "managed-native-process":
        errors.append(f"{manifest_path}: expected a native process")

    expected_egress = derive_package_egress_allowlist(catalog, package_id)
    if manifest.get("egress_allowlist") != expected_egress:
        errors.append(f"{manifest_path}: egress_allowlist drifted from sites.v1.json")

    expected_site_ids = derive_package_site_ids(catalog, package_id)
    cfg_schema_path = package_dir / "schemas" / "config.schema.json"
    if not cfg_schema_path.is_file():
        errors.append(f"missing schema: {cfg_schema_path}")
    else:
        cfg_schema = parse_json_object(read_bounded(cfg_schema_path, MAX_SITES_CONFIG_BYTES))
        enabled_prop = cfg_schema.get("properties", {}).get("enabled_site_ids", {})
        actual_enum = enabled_prop.get("items", {}).get("enum")
        if actual_enum != expected_site_ids:
            errors.append(
                f"{cfg_schema_path}: enabled_site_ids enum drifted "
                f"(schema={actual_enum}, expected={expected_site_ids})"
            )
        if enabled_prop.get("maxItems") != len(expected_site_ids):
            errors.append(
                f"{cfg_schema_path}: enabled_site_ids maxItems={enabled_prop.get('maxItems')} "
                f"(expected {len(expected_site_ids)})"
            )

    in_schema_path = package_dir / "schemas" / "subscription-backend.input.schema.json"
    if not in_schema_path.is_file():
        errors.append(f"missing schema: {in_schema_path}")
    else:
        in_schema = parse_json_object(read_bounded(in_schema_path, MAX_SITES_CONFIG_BYTES))
        actual_enum = in_schema.get("properties", {}).get("site_id", {}).get("enum")
        if actual_enum != expected_site_ids:
            errors.append(
                f"{in_schema_path}: site_id enum drifted "
                f"(schema={actual_enum}, expected={expected_site_ids})"
            )

    out_schema_path = package_dir / "schemas" / "subscription-backend.output.schema.json"
    parse_json_object(read_bounded(out_schema_path, MAX_SITES_CONFIG_BYTES))
    if target_specs is not None:
        try:
            verify_targets(manifest["runtime"].get("targets"), target_specs)
        except ValidationError as exc:
            errors.append(f"{manifest_path}: {exc}")
    return errors
