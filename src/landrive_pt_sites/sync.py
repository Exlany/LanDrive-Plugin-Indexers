"""Single-upstream Jackett Cardigann synchronization, local site overrides, profile packing, and validation."""

from __future__ import annotations

import collections
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from typing import Any
from urllib.parse import urlsplit

import yaml

from landrive_pt_sites.cardigann import ConversionResult, convert_cardigann_site
from landrive_pt_sites.compat_schema import (
    CardigannExportResult,
    convert_compat_site,
    convert_compat_to_cardigann,
    is_compat_site_doc,
)
from landrive_pt_sites.models import (
    MAX_CATALOG_SITES,
    MAX_DECLARATIVE_PACK_BYTES,
    MIN_ENGINE_VERSION,
    SCHEMA_VERSION,
    ValidationError,
    compute_sha256,
    validate_manifest,
    validate_plugin_manifest,
)
from landrive_pt_sites.overrides import (
    apply_cardigann_override,
    apply_site_definition_override,
    load_site_overrides,
)
from landrive_pt_sites.security import (
    MAX_INPUT_FILE_BYTES,
    SecurityRejectionError,
    has_control_chars,
    normalize_public_domain,
    safe_load_yaml,
    scan_output_redlines,
)

JACKETT_REPO = "https://github.com/Jackett/Jackett.git"
JACKETT_DEFINITIONS_SUBPATH = "src/Jackett.Common/Definitions"
DEFAULT_EXTRA_SITES_RELATIVE_PATH = Path("extra-sites")
DECLARATIVE_PACK_MAX_BYTES = MAX_DECLARATIVE_PACK_BYTES  # 4 MiB declarative-pack budget
_SAFE_GIT_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/+-]{0,127}$")


def resolve_default_extra_sites_dir() -> Path | None:
    """Finds the default local `extra-sites/` Cardigann overlay directory if present."""
    cwd_candidate = Path.cwd() / DEFAULT_EXTRA_SITES_RELATIVE_PATH
    if cwd_candidate.is_dir():
        return cwd_candidate
    repo_candidate = Path(__file__).resolve().parents[2] / DEFAULT_EXTRA_SITES_RELATIVE_PATH
    if repo_candidate.is_dir():
        return repo_candidate
    return None


def validate_git_ref(ref: str) -> str:
    """Validates a Git ref (commit SHA, tag, or branch) against option injection and malformed syntax."""
    if not isinstance(ref, str):
        raise SecurityRejectionError("git ref must be a string")
    cleaned = ref.strip()
    if (
        not cleaned
        or len(cleaned) > 128
        or has_control_chars(cleaned)
        or cleaned.startswith("-")
        or not _SAFE_GIT_REF_RE.fullmatch(cleaned)
        or ".." in cleaned
        or "//" in cleaned
        or "@{" in cleaned
        or cleaned.endswith("/")
        or cleaned.endswith(".")
        or cleaned.endswith(".lock")
    ):
        raise SecurityRejectionError(f"unsafe or invalid git ref '{ref}'")
    return cleaned


def _atomic_write_bytes(destination: Path, content: bytes) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".pt-pack-", dir=str(destination.parent))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, destination)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def fetch_jackett_upstream(cache_dir: Path, *, ref: str | None = None) -> tuple[Path, str]:
    """Sparse-clones or updates open-source `Jackett/Jackett` Cardigann definitions into `cache_dir`."""
    validated_ref = validate_git_ref(ref) if ref is not None else None
    repo_dir = cache_dir / "jackett"
    if (repo_dir / ".git").is_dir():
        if validated_ref is not None:
            subprocess.run(
                ["git", "-C", str(repo_dir), "fetch", "--depth", "1", "--", "origin", validated_ref],
                check=True,
            )
        else:
            subprocess.run(["git", "-C", str(repo_dir), "fetch", "--depth", "1", "--", "origin"], check=True)
        subprocess.run(["git", "-C", str(repo_dir), "checkout", "--force", "FETCH_HEAD"], check=True)
    else:
        repo_dir.parent.mkdir(parents=True, exist_ok=True)
        cmd = [
            "git",
            "clone",
            "--depth",
            "1",
            "--filter=blob:none",
            "--sparse",
            "--",
            JACKETT_REPO,
            str(repo_dir),
        ]
        subprocess.run(cmd, check=True)
        subprocess.run(
            ["git", "-C", str(repo_dir), "sparse-checkout", "set", JACKETT_DEFINITIONS_SUBPATH],
            check=True,
        )
        if validated_ref is not None:
            subprocess.run(
                ["git", "-C", str(repo_dir), "fetch", "--depth", "1", "--", "origin", validated_ref],
                check=True,
            )
            subprocess.run(["git", "-C", str(repo_dir), "checkout", "--force", "FETCH_HEAD"], check=True)
    commit_sha = subprocess.check_output(
        ["git", "-C", str(repo_dir), "rev-parse", "HEAD"], text=True
    ).strip()
    return repo_dir / JACKETT_DEFINITIONS_SUBPATH, commit_sha


def derive_egress_allowlist(
    sites: list[dict[str, Any]], *, allow_test_invalid: bool = False
) -> list[dict[str, Any]]:
    """Return the canonical union of primary and mirror HTTPS destinations."""
    domains = {
        normalize_public_domain(domain, allow_test_invalid=allow_test_invalid)
        for site in sites
        for domain in (site["domain"], *site.get("ext_domains", []))
    }
    return [
        {"domain": domain, "port": 443, "purpose": "search_and_fetch"}
        for domain in sorted(domains)
    ]


def sync_plugin_manifest_egress_allowlist(
    plugin_manifest_path: Path,
    catalog: dict[str, Any],
    *,
    extra_sites: list[dict[str, Any]] | None = None,
    allow_test_invalid: bool = False,
) -> int:
    """Synchronizes `landrive.plugin.json` `egress_allowlist` with all primary + mirror domains in `catalog` and optional `extra_sites`."""
    manifest = json.loads(plugin_manifest_path.read_text(encoding="utf-8"))
    manifest["egress_allowlist"] = derive_egress_allowlist(
        catalog["sites"] + (extra_sites or []), allow_test_invalid=allow_test_invalid
    )
    validate_plugin_manifest(manifest, allow_test_invalid=allow_test_invalid)
    serialized = json.dumps(manifest, ensure_ascii=False, indent=2) + "\n"
    redline_hits = scan_output_redlines(serialized, parsed_obj=manifest)
    if redline_hits:
        raise ValidationError(f"plugin manifest failed redline scan: {', '.join(redline_hits)}")
    encoded = serialized.encode("utf-8")
    if plugin_manifest_path.read_bytes() != encoded:
        _atomic_write_bytes(plugin_manifest_path, encoded)
    return len(manifest["egress_allowlist"])


def sync_jackett_upstream(
    cache_dir: Path,
    *,
    ref: str | None = None,
    overrides_path: Path | None = None,
    extra_sites_dir: Path | None = None,
) -> tuple[list[ConversionResult], dict[str, Any]]:
    """Fetches Jackett Cardigann YAML definitions, merges local `extra-sites/` overlay, and applies overrides."""
    site_overrides = load_site_overrides(overrides_path) if overrides_path is not None else {}
    j_dir, j_sha = fetch_jackett_upstream(cache_dir, ref=ref)
    jackett_results = load_and_convert_directory(
        j_dir,
        format_hint="cardigann",
        site_overrides=site_overrides,
    )
    for r in jackett_results:
        r.source_upstream = "jackett"

    results: list[ConversionResult] = list(jackett_results)
    upstream_valid_ids = {r.site_id for r in jackett_results if r.site is not None}

    extra_sites_label: str | None = None
    extra_sites_total = 0
    extra_sites_passed = 0
    extra_sites_skipped_duplicates: list[str] = []

    if extra_sites_dir is not None:
        if not extra_sites_dir.is_dir():
            raise ValueError(f"extra-sites directory does not exist: {extra_sites_dir}")
        try:
            extra_sites_label = extra_sites_dir.resolve().relative_to(Path.cwd().resolve()).as_posix()
        except ValueError:
            extra_sites_label = extra_sites_dir.name

        extra_results = load_and_convert_directory(
            extra_sites_dir,
            format_hint="cardigann",
            site_overrides=site_overrides,
        )
        extra_sites_total = len(extra_results)
        seen_extra_ids: set[str] = set()
        for r in extra_results:
            r.source_upstream = "extra-sites"
            if r.site_id in seen_extra_ids:
                raise ValidationError(
                    f"duplicate site id '{r.site_id}' in extra-sites directory '{extra_sites_label}'"
                )
            seen_extra_ids.add(r.site_id)
            if r.site_id in upstream_valid_ids:
                extra_sites_skipped_duplicates.append(r.site_id)
                continue
            results.append(r)
            if r.site is not None:
                extra_sites_passed += 1

    applied_ids = sorted(r.site_id for r in results if r.override_applied)
    overrides_label: str | None = None
    if overrides_path is not None:
        try:
            overrides_label = overrides_path.resolve().relative_to(Path.cwd().resolve()).as_posix()
        except ValueError:
            overrides_label = overrides_path.name

    upstream_meta: dict[str, Any] = {
        "source": "jackett",
        "repo": JACKETT_REPO,
        "commit": j_sha,
        "jackett_total_files": len(jackett_results),
        "jackett_passed_total": sum(1 for r in jackett_results if r.site is not None),
        "extra_sites_dir": extra_sites_label,
        "extra_sites_total": extra_sites_total,
        "extra_sites_passed": extra_sites_passed,
        "extra_sites_skipped_duplicates": sorted(extra_sites_skipped_duplicates),
        "total_files": len(results),
        "passed_total": sum(1 for r in results if r.site is not None),
        "rejected_security": sum(1 for r in results if r.status == "rejected_security"),
        "failed": sum(1 for r in results if r.status == "failed"),
        "overrides_file": overrides_label,
        "overrides_configured": sorted(site_overrides.keys()),
        "overrides_applied": applied_ids,
    }
    return results, upstream_meta


def _iter_source_entries(source_dir: Path) -> list[tuple[str, Path, Any, str | None, str | None]]:
    """Loads YAML/JSON files in `source_dir`, returning `(rel_path, file_path, entry_or_None, err_status, err_msg)`."""
    if not source_dir.is_dir():
        raise ValueError(f"source directory does not exist: {source_dir}")
    root = source_dir.resolve()
    files = sorted(
        p
        for p in source_dir.rglob("*")
        if (p.is_file() or p.is_symlink()) and p.suffix.lower() in (".yml", ".yaml", ".json")
    )

    items: list[tuple[str, Path, Any, str | None, str | None]] = []
    for file_path in files:
        if file_path.name.lower() == "schema.json":
            continue
        rel = file_path.relative_to(source_dir).as_posix()
        try:
            resolved = file_path.resolve(strict=True)
            if not resolved.is_relative_to(root):
                raise SecurityRejectionError("symlink escapes source directory")
            if not resolved.is_file():
                continue
            raw_bytes = resolved.read_bytes()
            if len(raw_bytes) > MAX_INPUT_FILE_BYTES:
                raise SecurityRejectionError(f"file exceeds {MAX_INPUT_FILE_BYTES} bytes")
            text = raw_bytes.decode("utf-8")
            if resolved.suffix.lower() == ".json":
                loaded = json.loads(text)
                if (
                    isinstance(loaded, dict)
                    and "$schema" in loaded
                    and "sites" not in loaded
                    and "domain" not in loaded
                    and "url" not in loaded
                ):
                    continue
            else:
                loaded = safe_load_yaml(text)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, yaml.YAMLError, SecurityRejectionError) as exc:
            status = "rejected_security" if isinstance(exc, SecurityRejectionError) else "failed"
            items.append((rel, file_path, None, status, str(exc)))
            continue

        entries: list[Any]
        if isinstance(loaded, dict) and isinstance(loaded.get("sites"), list):
            entries = loaded["sites"]
        elif isinstance(loaded, dict) and isinstance(loaded.get("indexers"), dict):
            entries = list(loaded["indexers"].values())
        elif isinstance(loaded, list):
            entries = loaded
        else:
            entries = [loaded]

        for entry in entries:
            items.append((rel, file_path, entry, None, None))
    return items


def load_and_convert_directory(
    source_dir: Path,
    *,
    format_hint: str = "auto",
    allow_test_invalid: bool = False,
    site_overrides: dict[str, dict[str, Any]] | None = None,
) -> list[ConversionResult]:
    """Recursively parses and converts every YAML/JSON site file in `source_dir`."""
    results: list[ConversionResult] = []
    overrides_map = site_overrides or {}
    for rel, file_path, entry, err_status, err_msg in _iter_source_entries(source_dir):
        if err_status is not None:
            results.append(
                ConversionResult(
                    source_file=rel,
                    site_id=file_path.stem.lower(),
                    name=file_path.stem,
                    source_format=format_hint,
                    framework="unknown",
                    access_type="unknown",
                    language="en",
                    protocol="declarative_html",
                    auth_mode="none",
                    status=err_status,
                    reason=err_msg,
                )
            )
            continue

        fmt = format_hint
        if fmt == "auto":
            fmt = "compat-site-schema" if is_compat_site_doc(entry) else "cardigann"
        if fmt in ("compat-site-schema", "external-site-json"):
            results.append(
                convert_compat_site(entry, source_file=rel, allow_test_invalid=allow_test_invalid)
            )
        else:
            candidate_id = (
                str(entry.get("id") or file_path.stem).strip().lower()
                if isinstance(entry, dict)
                else file_path.stem.lower()
            )
            override_entry = overrides_map.get(candidate_id) or overrides_map.get(file_path.stem.lower())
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
                    res.reason = f"site override rejected: {exc}"
            res.override_applied = cardigann_patched or site_patched
            results.append(res)
    return results


def export_compat_directory_to_cardigann(
    source_dir: Path,
    output_dir: Path,
    *,
    allow_test_invalid: bool = False,
) -> list[CardigannExportResult]:
    """Batch-converts sanitized compat-site-schema rules into open-source Cardigann YAML files."""
    output_dir.mkdir(parents=True, exist_ok=True)
    exported: list[CardigannExportResult] = []
    for rel, file_path, entry, err_status, err_msg in _iter_source_entries(source_dir):
        if err_status is not None:
            exported.append(
                CardigannExportResult(
                    source_file=rel,
                    site_id=file_path.stem.lower(),
                    name=file_path.stem,
                    status=err_status,
                    reason=err_msg,
                )
            )
            continue
        res = convert_compat_to_cardigann(entry, source_file=rel, allow_test_invalid=allow_test_invalid)
        if res.yaml_text is not None:
            dest = output_dir / f"{res.site_id}.yml"
            _atomic_write_bytes(dest, res.yaml_text.encode("utf-8"))
        exported.append(res)
    return exported


@dataclass
class PackWriteResult:
    profile: str
    catalog_path: Path
    manifest_path: Path
    site_count: int
    catalog_bytes: int
    catalog_sha256: str
    pack_revision: str
    within_pack_size_budget: bool
    within_catalog_site_limit: bool
    redline_hits: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "profile": self.profile,
            "catalog_path": str(self.catalog_path),
            "manifest_path": str(self.manifest_path),
            "site_count": self.site_count,
            "catalog_bytes": self.catalog_bytes,
            "catalog_sha256": self.catalog_sha256,
            "pack_revision": self.pack_revision,
            "within_pack_size_budget": self.within_pack_size_budget,
            "within_catalog_site_limit": self.within_catalog_site_limit,
            "redline_hits": self.redline_hits,
        }


def _prune_field_spec(spec: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in spec.items():
        if v is None or v == [] or v == {}:
            continue
        out[k] = v
    return out


def _prune_site_defaults(site: dict[str, Any]) -> dict[str, Any]:
    """Strips optional default/empty keys supported by Rust `#[serde(default)]` to minimize pack size."""
    out: dict[str, Any] = {
        "id": site["id"],
        "name": site["name"],
        "domain": site["domain"],
    }
    if site.get("ext_domains"):
        out["ext_domains"] = site["ext_domains"]
    if site.get("public"):
        out["public"] = True
    if site.get("language") and site["language"] != "zh":
        out["language"] = site["language"]
    if site.get("encoding"):
        out["encoding"] = site["encoding"]
    if site.get("media_type") and site["media_type"] != "all":
        out["media_type"] = site["media_type"]
    if site.get("protocol") and site["protocol"] != "declarative_html":
        out["protocol"] = site["protocol"]
    if site.get("result_num") not in (None, 100):
        out["result_num"] = site["result_num"]
    if site.get("login_path"):
        out["login_path"] = site["login_path"]

    search = site.get("search") or {}
    clean_search: dict[str, Any] = {}
    if search.get("paths"):
        clean_paths = []
        for p in search["paths"]:
            cp: dict[str, Any] = {"path": p["path"]}
            if p.get("media_type") and p["media_type"] != "all":
                cp["media_type"] = p["media_type"]
            if p.get("method"):
                cp["method"] = p["method"]
            clean_paths.append(cp)
        clean_search["paths"] = clean_paths
    if search.get("params"):
        clean_search["params"] = search["params"]
    if search.get("batch"):
        clean_search["batch"] = search["batch"]
    if search.get("imdbid_format"):
        clean_search["imdbid_format"] = search["imdbid_format"]
    if search.get("result_media_type"):
        clean_search["result_media_type"] = search["result_media_type"]
    if clean_search:
        out["search"] = clean_search

    if site.get("browse"):
        out["browse"] = site["browse"]

    cat = site.get("category") or {}
    clean_cat: dict[str, Any] = {}
    for k in ("field", "delimiter", "param"):
        if cat.get(k) is not None:
            clean_cat[k] = cat[k]
    for grp in ("movie", "tv", "music"):
        if cat.get(grp):
            clean_cat[grp] = [
                {ek: ev for ek, ev in entry.items() if ev is not None}
                for entry in cat[grp]
            ]
    if clean_cat:
        out["category"] = clean_cat

    torrents = site.get("torrents") or {}
    clean_torrents: dict[str, Any] = {}
    if torrents.get("list_selector"):
        clean_torrents["list_selector"] = torrents["list_selector"]
    if torrents.get("fields"):
        clean_torrents["fields"] = {
            fn: _prune_field_spec(fs) for fn, fs in torrents["fields"].items()
        }
    if clean_torrents:
        out["torrents"] = clean_torrents

    if site.get("rss"):
        rss = site["rss"]
        clean_rss: dict[str, Any] = {}
        if rss.get("feed_path"):
            clean_rss["feed_path"] = rss["feed_path"]
        for k in ("preserve_params", "credential_params", "expired_markers"):
            if rss.get(k):
                clean_rss[k] = rss[k]
        if rss.get("fields"):
            clean_rss["fields"] = {fn: _prune_field_spec(fs) for fn, fs in rss["fields"].items()}
        out["rss"] = clean_rss

    rl = site.get("rate_limit")
    default_rl = {"interval_secs": 60, "max_requests": 15, "min_delay_secs": 2, "timeout_secs": 20}
    if rl and rl != default_rl:
        out["rate_limit"] = rl

    pr = site.get("promotion_rules")
    default_pr = {
        "default_download_percent": 100,
        "default_upload_percent": 100,
        "free_tags": [],
        "half_tags": [],
        "double_upload_tags": [],
        "hr_tags": [],
    }
    if pr and pr != default_pr:
        out["promotion_rules"] = pr

    return out


def write_verified_pack(
    sites: list[dict[str, Any]],
    output_dir: Path,
    *,
    profile: str = "default",
    compact: bool = True,
    pack_revision: str | None = None,
    allow_test_invalid: bool = False,
    enforce_site_limit: bool = True,
    catalog_filename: str = "site-pack.v1.json",
    manifest_filename: str = "site-pack.manifest.json",
    sealed_pack: dict[str, Any] | None = None,
) -> PackWriteResult:
    """Writes a deterministic, redline-checked, SHA-256 verified `SitePackCatalog v1` + manifest."""
    deduped: dict[str, dict[str, Any]] = {}
    for site in sites:
        deduped[site["id"]] = _prune_site_defaults(site) if compact else site
    sorted_sites = [deduped[k] for k in sorted(deduped)]

    catalog = {
        "schema_version": SCHEMA_VERSION,
        "sites": sorted_sites,
    }
    if compact:
        catalog_text = json.dumps(catalog, ensure_ascii=False, separators=(",", ":"), sort_keys=True) + "\n"
    else:
        catalog_text = json.dumps(catalog, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    catalog_bytes = catalog_text.encode("utf-8")
    sha = compute_sha256(catalog_bytes)
    rev = pack_revision or f"v1-{profile}-{sha[:12]}"

    manifest: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "pack_revision": rev,
        "site_count": len(sorted_sites),
        "catalog_sha256": sha,
        "min_engine_version": MIN_ENGINE_VERSION,
    }
    if sealed_pack is not None:
        manifest["sealed_pack"] = sealed_pack
    manifest_text = json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    manifest_bytes = manifest_text.encode("utf-8")

    # Fail-closed validation + redline scan before touching disk
    validate_manifest(
        manifest,
        catalog_bytes,
        catalog,
        allow_test_invalid=allow_test_invalid,
        enforce_site_limit=enforce_site_limit,
    )
    redline_hits = sorted(
        set(
            scan_output_redlines(catalog_text, parsed_obj=catalog)
            + scan_output_redlines(manifest_text, parsed_obj=manifest)
        )
    )
    if redline_hits:
        raise ValidationError(f"redline gate blocked output for profile '{profile}': {', '.join(redline_hits)}")

    catalog_path = output_dir / catalog_filename
    manifest_path = output_dir / manifest_filename
    _atomic_write_bytes(catalog_path, catalog_bytes)
    _atomic_write_bytes(manifest_path, manifest_bytes)

    return PackWriteResult(
        profile=profile,
        catalog_path=catalog_path,
        manifest_path=manifest_path,
        site_count=len(sorted_sites),
        catalog_bytes=len(catalog_bytes),
        catalog_sha256=sha,
        pack_revision=rev,
        within_pack_size_budget=len(catalog_bytes) <= DECLARATIVE_PACK_MAX_BYTES,
        within_catalog_site_limit=len(sorted_sites) <= MAX_CATALOG_SITES,
        redline_hits=redline_hits,
    )


def _norm_host(url: str) -> str:
    s = (url or "").strip()
    if not s:
        return ""
    if "://" not in s:
        s = "https://" + s
    h = (urlsplit(s).hostname or "").lower().rstrip(".")
    return h[4:] if h.startswith("www.") else h


def _root_domain(host: str) -> str:
    parts = host.split(".")
    if len(parts) >= 3 and parts[-2] in ("co", "com", "org", "net", "edu", "gov", "ac", "pp"):
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def cross_reference_external_site_index(
    results: list[ConversionResult],
    external_index_path: Path,
) -> dict[str, Any]:
    """Cross-references converted sites against an external unauthenticated public site directory summary."""
    external_data = json.loads(external_index_path.read_text(encoding="utf-8"))
    domain_to_ids: dict[str, list[str]] = collections.defaultdict(list)
    id_set: set[str] = set()
    for r in results:
        if r.site is None:
            continue
        id_set.add(r.site_id.lower())
        for d in r.domains:
            h = _norm_host(d)
            if h:
                domain_to_ids[h].append(r.site_id)
                domain_to_ids[_root_domain(h)].append(r.site_id)

    matched: list[dict[str, Any]] = []
    unmatched: list[dict[str, Any]] = []
    for domain_key, info in sorted(external_data.items()):
        url = str(info.get("url") or "")
        ext_id = str(info.get("id") or "").lower()
        h = _norm_host(url or domain_key)
        rd = _root_domain(h)
        hits = sorted(set(domain_to_ids.get(h, []) + domain_to_ids.get(rd, [])))
        if not hits and ext_id in id_set:
            hits = [ext_id]
        if hits:
            matched.append({"domain": domain_key, "external_id": ext_id, "name": info.get("name"), "matched_ids": hits})
        else:
            unmatched.append({"domain": domain_key, "external_id": ext_id, "name": info.get("name"), "url": url})

    total = len(external_data)
    return {
        "external_index_total": total,
        "matched_count": len(matched),
        "unmatched_count": len(unmatched),
        "coverage_percent": round(len(matched) / total * 100.0, 2) if total else 0.0,
        "matched": matched,
        "unmatched": unmatched,
    }


def summarize_results(results: list[ConversionResult]) -> dict[str, Any]:
    by_status = collections.Counter(r.status for r in results)
    by_framework = collections.Counter(r.framework for r in results)
    by_access = collections.Counter(r.access_type for r in results)
    by_protocol = collections.Counter(r.protocol for r in results if r.site is not None)
    by_auth = collections.Counter(r.auth_mode for r in results)
    by_lang = collections.Counter(r.language for r in results)
    by_upstream = collections.Counter(r.source_upstream for r in results if r.source_upstream)
    gap_counts = collections.Counter()
    for r in results:
        for g in r.engine_gaps:
            gap_counts[g] += 1

    passed = by_status["ok_full"] + by_status["ok_adapted"]
    total = len(results)
    eligible_https = total - by_status["rejected_security"]

    summary: dict[str, Any] = {
        "total_files": total,
        "passed_total": passed,
        "passed_full_fidelity": by_status["ok_full"],
        "passed_adapted_with_gaps": by_status["ok_adapted"],
        "rejected_security": by_status["rejected_security"],
        "failed": by_status["failed"],
        "overall_pass_rate_percent": round(passed / total * 100.0, 2) if total else 0.0,
        "https_eligible_pass_rate_percent": round(passed / eligible_https * 100.0, 2) if eligible_https else 0.0,
        "total_redacted_credentials": sum(r.redacted_count for r in results),
        "by_framework": dict(by_framework.most_common()),
        "by_access_type": dict(by_access.most_common()),
        "by_protocol": dict(by_protocol.most_common()),
        "by_auth_mode": dict(by_auth.most_common()),
        "top_languages": dict(by_lang.most_common(15)),
        "engine_gap_counts": dict(gap_counts.most_common()),
        "rejected_security_details": [r.to_dict() for r in results if r.status == "rejected_security"],
        "failed_details": [r.to_dict() for r in results if r.status == "failed"],
    }
    if by_upstream:
        summary["by_upstream"] = dict(by_upstream.most_common())
    override_ids = sorted(r.site_id for r in results if r.override_applied)
    if override_ids:
        summary["overrides_applied_count"] = len(override_ids)
        summary["overrides_applied_ids"] = override_ids
    return summary
