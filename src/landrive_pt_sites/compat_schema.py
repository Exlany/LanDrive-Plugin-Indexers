"""Third-party compatible site schema (`compat-site-schema` / `external-site-json`) converter.

Converts user-supplied, sanitized external YAML/JSON site rule definitions into:
1. LanDrive canonical `SitePackCatalog v1` (`convert_compat_site`), and
2. Unified open-source Cardigann v11/v12 YAML (`convert_compat_to_cardigann`).

Strictly credential-free and fail-closed on SSRF/domain security boundaries. Never bundles
restricted upstream rule packs or personal credentials, and never bypasses authentication.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any

import yaml

from landrive_pt_sites.cardigann import ConversionResult
from landrive_pt_sites.models import (
    MAX_CASE_MAP_ENTRIES,
    MAX_FIELD_FILTERS,
    MAX_FIELD_SELECTORS,
    MAX_SITE_CATEGORY_ENTRIES,
    MAX_SITE_FIELDS,
    MAX_SITE_MIRROR_DOMAINS,
    MAX_SITE_SEARCH_PATHS,
    MAX_SITE_SEARCH_PARAMS,
    SITE_ID_RE,
    ValidationError,
    validate_site_definition,
    validate_template_ast,
)
from landrive_pt_sites.security import (
    CREDENTIAL_KEYS,
    MAX_FILTER_ARG_BYTES,
    RUNTIME_USER_CONFIG_KEYS,
    SENSITIVE_QUERY_KEYS,
    SecurityRejectionError,
    contains_credential_literal,
    has_control_chars,
    is_credential_param_name,
    is_linear_safe_regex,
    normalize_public_domain,
    normalize_rust_regex,
    sanitize_relative_path,
    scan_output_redlines,
)
from landrive_pt_sites.templates import (
    TemplateCompileError,
    _render_ast_to_go_template,
    compile_jinja_template,
)

# Known generic & derived site frameworks supported by compat-site-schema definitions.
KNOWN_COMPAT_SCHEMAS: frozenset[str] = frozenset({
    "NexusPhp",
    "Gazelle",
    "Unit3d",
    "DiscuzX",
    "Xbtit",
    "SmallHorse",
    "NexusProject",
    "NexusRabbit",
    "NexusHhanclub",
    "NexusAudiences",
    "StarSpace",
    "Ipt",
    "TorrentLeech",
    "FileList",
    "TNode",
    "MTorrent",
    "Yema",
    "HDDolby",
    "HDArea",
    "ColaPT",
    "Zhixing",
    "Bitpt",
    "RousiPro",
    "SunnyPT",
    "Piggo",
    "FluxTorrent",
    "StageAbove",
})

# Maps compat-site-schema `parser` / `protocol` declarations to LanDrive `SiteProtocolKind`.
# Specialized tracker adapters without generic declarative HTML/JSON mapping are tagged with gaps.
_COMPAT_PARSER_TO_PROTOCOL: dict[str, tuple[str, str | None]] = {
    "": ("declarative_html", None),
    "declarative_html": ("declarative_html", None),
    "html": ("declarative_html", None),
    "torznab": ("torznab", None),
    "rss": ("rss_feed", None),
    "rss_feed": ("rss_feed", None),
    "rest_token_v1": ("rest_token_v1", None),
    "rest_api_key_v1": ("rest_api_key_v1", None),
    "rest_apikey_v1": ("rest_api_key_v1", None),
    "csrf_session_v1": ("csrf_session_v1", None),
    "peer_go_v1": ("peer_go_v1", None),
    "peergo_v1": ("peer_go_v1", None),
    "open_json_v1": ("open_json_v1", None),
    # 15 specialized external tracker adapters
    "mtorrent": ("rest_api_key_v1", "compat_specialized_adapter_mtorrent"),
    "tnodespider": ("csrf_session_v1", "compat_specialized_adapter_tnode"),
    "tnode": ("csrf_session_v1", "compat_specialized_adapter_tnode"),
    "hddolby": ("rest_api_key_v1", "compat_specialized_adapter_hddolby"),
    "hdarea": ("rest_api_key_v1", "compat_specialized_adapter_hdarea"),
    "colapt": ("rest_api_key_v1", "compat_specialized_adapter_colapt"),
    "piggo": ("rest_token_v1", "compat_specialized_adapter_piggo"),
    "rousipro": ("peer_go_v1", "compat_specialized_adapter_rousi"),
    "sunnypt": ("rest_api_key_v1", "compat_specialized_adapter_sunnypt"),
    "yema": ("rest_api_key_v1", "compat_specialized_adapter_yema"),
    "fluxtorrent": ("rest_api_key_v1", "compat_specialized_adapter_fluxtorrent"),
    "stageabove": ("rest_token_v1", "compat_specialized_adapter_stageabove"),
    "milkie": ("open_json_v1", "compat_specialized_adapter_milkie"),
    "torrentleech": ("csrf_session_v1", "compat_specialized_adapter_torrentleech"),
    "haidan": ("declarative_html", "compat_specialized_adapter_haidan"),
    "hdwing": ("declarative_html", "compat_specialized_adapter_hdwing"),
}

_MEDIA_MAP = {
    "": "all",
    "all": "all",
    "movie": "movie",
    "movies": "movie",
    "tv": "tv",
    "series": "tv",
    "music": "music",
    "audio": "music",
}

_PARAM_PLACEHOLDER_MAP: tuple[tuple[str, str], ...] = (
    ("{keyword}", "{{ .Keywords }}"),
    ("{page}", "{{ .Query.Page }}"),
    ("{imdbid}", "{{ .Query.IMDBID }}"),
    ("{imdbid_num}", "{{ .Query.IMDBIDShort }}"),
)


# Declarative parsers that can be represented directly as Cardigann YAML without a custom API adapter.
_DECLARATIVE_COMPAT_PARSERS: frozenset[str] = frozenset({
    "",
    "declarative_html",
    "html",
    "rss",
    "rss_feed",
    "torznab",
})

SKIP_REASON_REQUIRES_API_ADAPTER = "requires_api_adapter"


@dataclass
class CardigannExportResult:
    """Result of translating a compat-site-schema definition into open-source Cardigann YAML."""

    source_file: str
    site_id: str
    name: str
    status: str  # "ok" | "ok_adapted" | "skipped" | "rejected_security" | "failed"
    cardigann_doc: dict[str, Any] | None = None
    yaml_text: str | None = None
    reason: str | None = None
    skip_reason: str | None = None
    redacted_count: int = 0
    warnings: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    conversions: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "source_file": self.source_file,
            "site_id": self.site_id,
            "name": self.name,
            "status": self.status,
            "reason": self.reason,
            "redacted_count": self.redacted_count,
            "warnings": sorted(set(self.warnings)),
            "domains": self.domains,
        }
        if self.skip_reason is not None:
            out["skip_reason"] = self.skip_reason
        if self.conversions:
            out["conversions"] = list(self.conversions)
        return out


def is_compat_site_doc(doc: Any) -> bool:
    """Heuristically detects whether a parsed mapping uses compat-site-schema / external-site-json format."""
    if not isinstance(doc, dict):
        return False
    # Cardigann always declares `links: [...]` + `caps: {...}`, while compat-site-schema uses `domain`/`url` + `torrents`
    if ("domain" in doc or "url" in doc) and "links" not in doc:
        return True
    if "torrents" in doc and isinstance(doc.get("torrents"), dict):
        return True
    return False


def _extract_compat_domains(
    raw: dict[str, Any],
    *,
    allow_test_invalid: bool,
) -> tuple[str, list[str], list[str]]:
    """Normalizes primary domain (from `domain` or `url`) and mirror `ext_domains`."""
    primary_raw = raw.get("domain") or raw.get("url")
    primary_domain = normalize_public_domain(primary_raw, allow_test_invalid=allow_test_invalid)
    ext_domains: list[str] = []
    gaps: list[str] = []

    # If both `domain` and `url` are present and point to different valid HTTPS hosts, keep `url` as mirror
    if raw.get("domain") and raw.get("url"):
        url_norm = normalize_public_domain(raw.get("url"), allow_test_invalid=allow_test_invalid)
        if url_norm != primary_domain and url_norm not in ext_domains:
            ext_domains.append(url_norm)

    raw_ext = raw.get("ext_domains") or []
    if not isinstance(raw_ext, list):
        raise ValueError("ext_domains must be a list")
    for item in raw_ext:
        norm = normalize_public_domain(item, allow_test_invalid=allow_test_invalid)
        if norm != primary_domain and norm not in ext_domains:
            ext_domains.append(norm)
    if len(ext_domains) > MAX_SITE_MIRROR_DOMAINS:
        ext_domains = ext_domains[:MAX_SITE_MIRROR_DOMAINS]
        gaps.append("ext_domains_truncated_32")
    return primary_domain, ext_domains, gaps


def _audit_subtitles_section(raw_subtitles: Any, gaps: list[str], redacted_counter: list[int]) -> None:
    """Audits optional `subtitles` section for leaked credentials and records engine gap."""
    if not isinstance(raw_subtitles, dict):
        return
    gaps.append("subtitles_section_missing_in_engine_v1")
    sub_search = raw_subtitles.get("search")
    if not isinstance(sub_search, dict):
        return
    for path_entry in sub_search.get("paths") or []:
        if isinstance(path_entry, dict) and path_entry.get("path"):
            try:
                sanitize_relative_path(str(path_entry["path"]), redacted_counter)
            except SecurityRejectionError:
                redacted_counter[0] += 1
    if isinstance(sub_search.get("params"), dict):
        for pk, pv in sub_search["params"].items():
            if is_credential_param_name(str(pk)) or str(pk).lower() in SENSITIVE_QUERY_KEYS or contains_credential_literal(str(pv)):
                redacted_counter[0] += 1


def _strip_runtime_user_fields(raw: dict[str, Any], redacted_counter: list[int]) -> None:
    """Counts and strips runtime-only user credentials (including string `rss` URLs with passkeys)."""
    for k in list(raw.keys()):
        kl = str(k).lower()
        if kl in CREDENTIAL_KEYS:
            redacted_counter[0] += 1
        elif kl == "rss" and isinstance(raw.get(k), str) and raw[k].strip():
            # Runtime user private RSS URL must never enter static rule packs
            redacted_counter[0] += 1
        elif kl in RUNTIME_USER_CONFIG_KEYS:
            # Non-credential runtime preference (proxy/pri/note/downloader/etc.); never emitted
            continue


def _project_compat_filter(raw: Any, gaps: list[str], redacted_counter: list[int]) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ValueError("filter entry must be a mapping")
    name = str(raw.get("name", "")).strip().lower()
    args = raw.get("args")

    if name == "re_search":
        if isinstance(args, list) and args:
            pat = str(args[0])
            grp = int(args[1]) if len(args) > 1 else 0
        elif isinstance(args, str):
            pat = args
            grp = 0
        else:
            pat = str(raw.get("pattern", ""))
            grp = int(raw.get("group", 0))
        if grp < 0:
            raise ValueError("re_search group must be non-negative")
        pat = normalize_rust_regex(pat)
        ok, err = is_linear_safe_regex(pat)
        if not ok:
            raise ValueError(f"unsafe re_search regex: {err}")
        return {"name": "re_search", "pattern": pat, "group": grp}

    if name == "split":
        if isinstance(args, list) and args:
            sep = str(args[0])
            idx = int(args[1]) if len(args) > 1 else 0
        else:
            sep = str(raw.get("separator", ""))
            idx = int(raw.get("index", 0))
        if (
            len(sep.encode("utf-8")) > MAX_FILTER_ARG_BYTES
            or has_control_chars(sep)
            or contains_credential_literal(sep)
        ):
            raise ValueError("invalid split separator")
        return {"name": "split", "separator": sep, "index": idx}

    if name == "replace":
        if isinstance(args, list) and args:
            src = str(args[0])
            dst = str(args[1]) if len(args) > 1 else ""
        else:
            src = str(raw.get("from", ""))
            dst = str(raw.get("to", ""))
        if (
            len(src.encode("utf-8")) > MAX_FILTER_ARG_BYTES
            or len(dst.encode("utf-8")) > MAX_FILTER_ARG_BYTES
            or has_control_chars(src)
            or has_control_chars(dst)
            or contains_credential_literal(src)
            or contains_credential_literal(dst)
        ):
            raise ValueError("invalid replace filter operand")
        return {"name": "replace", "from": src, "to": dst}

    if name in ("strip", "trim"):
        return {"name": "strip"}

    if name in ("appendleft", "append_left"):
        prefix = str(args if args is not None else raw.get("prefix", ""))
        if (
            len(prefix.encode("utf-8")) > MAX_FILTER_ARG_BYTES
            or has_control_chars(prefix)
            or contains_credential_literal(prefix)
        ):
            raise ValueError("invalid append_left prefix")
        return {"name": "append_left", "prefix": prefix}

    if name in ("appendright", "append_right"):
        suffix = str(args if args is not None else raw.get("suffix", ""))
        if (
            len(suffix.encode("utf-8")) > MAX_FILTER_ARG_BYTES
            or has_control_chars(suffix)
            or contains_credential_literal(suffix)
        ):
            raise ValueError("invalid append_right suffix")
        return {"name": "append_right", "suffix": suffix}

    if name in ("querystring", "query_string"):
        key = str(args if args is not None else raw.get("key", ""))
        if not key or len(key.encode("utf-8")) > MAX_FILTER_ARG_BYTES or has_control_chars(key):
            raise ValueError("invalid query_string key")
        if is_credential_param_name(key):
            redacted_counter[0] += 1
            raise ValueError(f"query_string cannot target credential key '{key}'")
        return {"name": "query_string", "key": key}

    if name in ("dateparse", "date_parse"):
        if args:
            gaps.append("filter_dateparse_format_arg_missing_in_engine_v1")
        return {"name": "date_parse"}

    if name in ("lowercase", "lower"):
        return {"name": "lowercase"}

    if name in ("uppercase", "upper"):
        return {"name": "uppercase"}

    raise ValueError(f"unsupported compat-site-schema filter '{name}'")


def _project_compat_fields(raw_fields: Any, gaps: list[str], redacted_counter: list[int]) -> dict[str, Any]:
    if not isinstance(raw_fields, dict):
        return {}
    if len(raw_fields) > MAX_SITE_FIELDS:
        raise ValueError(f"fields exceed {MAX_SITE_FIELDS}")
    projected: dict[str, Any] = {}
    for field_name, spec in sorted(raw_fields.items()):
        name = str(field_name).strip()
        if not isinstance(spec, dict):
            raise ValueError(f"field '{name}' spec must be a mapping")
        raw_case = spec.get("case") if "case" in spec else spec.get("case_map")
        case_map: dict[str, str] = {}
        if isinstance(raw_case, dict):
            if len(raw_case) > MAX_CASE_MAP_ENTRIES:
                raise ValueError(f"field '{name}' case_map exceeds {MAX_CASE_MAP_ENTRIES}")
            for ck, cv in sorted(raw_case.items(), key=lambda kv: str(kv[0])):
                case_map[str(ck)] = str(cv)

        template_ast = None
        if spec.get("template") is not None:
            validate_template_ast(spec["template"])
            template_ast = spec["template"]
        elif spec.get("text") is not None:
            template_ast = compile_jinja_template(str(spec["text"]))

        raw_filters = spec.get("filters") or []
        if not isinstance(raw_filters, list) or len(raw_filters) > MAX_FIELD_FILTERS:
            raise ValueError(f"field '{name}' filters invalid or exceed {MAX_FIELD_FILTERS}")
        filters = [_project_compat_filter(f, gaps, redacted_counter) for f in raw_filters]

        raw_selectors = spec.get("selectors") or []
        if isinstance(raw_selectors, str):
            selectors = [raw_selectors]
        elif isinstance(raw_selectors, list):
            selectors = [str(s) for s in raw_selectors]
        else:
            raise ValueError(f"field '{name}' selectors must be list or string")
        if len(selectors) > MAX_FIELD_SELECTORS:
            raise ValueError(f"field '{name}' selectors exceed {MAX_FIELD_SELECTORS}")

        selector = str(spec["selector"]) if spec.get("selector") is not None else None
        attribute = str(spec["attribute"]) if spec.get("attribute") is not None else None
        remove = str(spec["remove"]) if spec.get("remove") is not None else None

        index_val: int | None = None
        if spec.get("index") is not None:
            raw_idx = int(spec["index"])
            if raw_idx < 0:
                gaps.append("field_negative_index_missing_in_engine_v1")
            else:
                index_val = raw_idx

        contents_val: int | None = None
        if spec.get("contents") is not None:
            raw_contents = int(spec["contents"])
            if raw_contents < 0:
                gaps.append("field_negative_contents_index_missing_in_engine_v1")
            else:
                contents_val = raw_contents

        projected[name] = {
            "selector": selector,
            "selectors": selectors,
            "attribute": attribute,
            "remove": remove,
            "index": index_val,
            "contents": contents_val,
            "case_map": case_map,
            "template": template_ast,
            "filters": filters,
        }
    return projected


def convert_compat_site(
    raw: Any,
    *,
    source_file: str,
    allow_test_invalid: bool = False,
) -> ConversionResult:
    """Converts a compat-site-schema YAML/JSON site definition into canonical SitePackCatalog v1."""
    if not isinstance(raw, dict):
        return ConversionResult(
            source_file=source_file,
            site_id="unknown",
            name="unknown",
            source_format="compat-site-schema",
            framework="unknown",
            access_type="private",
            language="zh",
            protocol="declarative_html",
            auth_mode="cookie",
            status="failed",
            reason="site rule root must be a mapping",
        )

    redacted_counter = [0]
    gaps: list[str] = []
    _strip_runtime_user_fields(raw, redacted_counter)

    raw_id = str(raw.get("id", "")).strip().lower()
    if not raw_id or not SITE_ID_RE.match(raw_id):
        return ConversionResult(
            source_file=source_file,
            site_id=raw_id or "invalid",
            name=str(raw.get("name") or raw_id),
            source_format="compat-site-schema",
            framework=str(raw.get("schema") or "CompatSiteSchema"),
            access_type="public" if raw.get("public") else "private",
            language=str(raw.get("language") or "zh"),
            protocol="declarative_html",
            auth_mode="cookie",
            status="failed",
            reason=f"invalid site id '{raw_id}'",
            redacted_count=redacted_counter[0],
        )

    name = str(raw.get("name", "")).strip()
    schema_name = str(raw.get("schema") or raw.get("parser") or "NexusPhp")
    public_raw = raw.get("public", False)
    public = bool(public_raw) if not isinstance(public_raw, str) else public_raw.lower() in ("1", "true", "yes")
    access_type = "public" if public else "private"
    language = str(raw.get("language", "zh") or "zh").strip()

    raw_proto = str(raw.get("protocol", raw.get("parser", "")) or "").strip().lower()
    if raw_proto not in _COMPAT_PARSER_TO_PROTOCOL:
        return ConversionResult(
            source_file=source_file,
            site_id=raw_id,
            name=name or raw_id,
            source_format="compat-site-schema",
            framework=schema_name,
            access_type=access_type,
            language=language,
            protocol=raw_proto or "unknown",
            auth_mode="unknown",
            status="failed",
            reason=f"unsupported compat-site-schema parser/protocol '{raw_proto}'",
            redacted_count=redacted_counter[0],
        )
    protocol, proto_gap = _COMPAT_PARSER_TO_PROTOCOL[raw_proto]
    if proto_gap:
        gaps.append(proto_gap)

    auth_mode = (
        "none"
        if public
        else "apikey"
        if protocol in ("rest_api_key_v1", "peer_go_v1")
        else "token"
        if protocol == "rest_token_v1"
        else "cookie"
    )

    try:
        primary_domain, ext_domains, dom_gaps = _extract_compat_domains(
            raw, allow_test_invalid=allow_test_invalid
        )
        gaps.extend(dom_gaps)

        media_raw = str(raw.get("media_type", "all") or "all").strip().lower()
        if media_raw not in _MEDIA_MAP:
            raise ValueError(f"unsupported media_type '{media_raw}'")
        media_type = _MEDIA_MAP[media_raw]

        encoding = str(raw["encoding"]).strip() if raw.get("encoding") else None
        result_num = int(raw["result_num"]) if raw.get("result_num") is not None else 100
        login_path = (
            sanitize_relative_path(str(raw["login_path"]), redacted_counter) if raw.get("login_path") else None
        )

        # Search
        search_obj = raw.get("search") if isinstance(raw.get("search"), dict) else {}
        raw_paths = search_obj.get("paths") or []
        if not isinstance(raw_paths, list) or len(raw_paths) > MAX_SITE_SEARCH_PATHS:
            raise ValueError("invalid search.paths")
        search_paths: list[dict[str, Any]] = []
        for entry in raw_paths:
            if not isinstance(entry, dict) or not entry.get("path"):
                raise ValueError("invalid search path entry")
            pm = str(entry.get("type", entry.get("media_type", "all")) or "all").strip().lower()
            if pm not in _MEDIA_MAP:
                raise ValueError(f"invalid search path media_type '{pm}'")
            method = str(entry["method"]).strip().lower() if entry.get("method") else None
            search_paths.append({
                "path": sanitize_relative_path(str(entry["path"]), redacted_counter),
                "media_type": _MEDIA_MAP[pm],
                "method": method,
            })

        search_params: dict[str, str] = {}
        if isinstance(search_obj.get("params"), dict):
            for pk, pv in sorted(search_obj["params"].items(), key=lambda kv: str(kv[0])):
                ks = str(pk)
                if ks.lower() in CREDENTIAL_KEYS or ks.lower() in SENSITIVE_QUERY_KEYS:
                    redacted_counter[0] += 1
                    continue
                vs = str(pv)
                if contains_credential_literal(vs):
                    redacted_counter[0] += 1
                    continue
                search_params[ks] = vs
            if len(search_params) > MAX_SITE_SEARCH_PARAMS:
                raise ValueError("search.params exceeds limit")

        batch_src = search_obj.get("batch") if isinstance(search_obj.get("batch"), dict) else raw.get("batch")
        batch = None
        if isinstance(batch_src, dict):
            batch = {
                "delimiter": str(batch_src.get("delimiter", " ")),
                "space_replace": str(batch_src.get("space_replace", "")),
            }

        imdbid_format = str(search_obj["imdbid_format"]) if search_obj.get("imdbid_format") else None
        raw_rmt = (
            search_obj.get("result_media_type")
            if search_obj.get("result_media_type") is not None
            else raw.get("result_media_type")
        )
        if isinstance(raw_rmt, bool):
            result_media_type = "requested" if raw_rmt else None
        elif raw_rmt:
            result_media_type = str(raw_rmt)
        else:
            result_media_type = None

        # Browse
        browse = None
        if isinstance(raw.get("browse"), dict) and raw["browse"].get("path"):
            browse = {
                "path": sanitize_relative_path(str(raw["browse"]["path"]), redacted_counter),
                "start": int(raw["browse"]["start"]) if raw["browse"].get("start") is not None else 0,
            }
            if raw["browse"].get("list") or raw["browse"].get("fields"):
                gaps.append("browse_override_list_fields_missing_in_engine_v1")

        # Categories
        cat_obj = raw.get("category") if isinstance(raw.get("category"), dict) else {}

        def _cat_list(key: str) -> list[dict[str, Any]]:
            raw_grp = cat_obj.get(key) or []
            if not isinstance(raw_grp, list) or len(raw_grp) > MAX_SITE_CATEGORY_ENTRIES:
                raise ValueError(f"invalid category.{key}")
            out: list[dict[str, Any]] = []
            seen: set[str] = set()
            for item in raw_grp:
                if not isinstance(item, dict) or item.get("id") is None:
                    raise ValueError(f"invalid category.{key} item")
                cid = str(item["id"]).strip()
                if cid in seen:
                    continue
                seen.add(cid)
                if item.get("params"):
                    gaps.append("category_entry_extra_params_missing_in_engine_v1")
                out.append({
                    "id": cid,
                    "cat": str(item["cat"]).strip() if item.get("cat") is not None else "",
                    "desc": str(item["desc"]) if item.get("desc") is not None else None,
                    "param": str(item["param"]) if item.get("param") is not None else None,
                    "value": str(item["value"]) if item.get("value") is not None else None,
                })
            return out

        category = {
            "field": str(cat_obj["field"]) if cat_obj.get("field") is not None else None,
            "delimiter": str(cat_obj["delimiter"]) if cat_obj.get("delimiter") is not None else None,
            "param": str(cat_obj["param"]) if cat_obj.get("param") is not None else None,
            "movie": _cat_list("movie"),
            "tv": _cat_list("tv"),
            "music": _cat_list("music"),
        }

        # Subtitles section audit
        if raw.get("subtitles"):
            _audit_subtitles_section(raw["subtitles"], gaps, redacted_counter)

        # Torrents
        torrents_obj = raw.get("torrents") if isinstance(raw.get("torrents"), dict) else {}
        list_obj = torrents_obj.get("list") if isinstance(torrents_obj.get("list"), dict) else {}
        list_selector = str(list_obj.get("selector", torrents_obj.get("list_selector", "")) or "").strip()

        if protocol == "declarative_html" and not list_selector:
            if search_paths and all(p["path"].endswith(".xml") or "rss" in p["path"].lower() for p in search_paths):
                protocol = "rss_feed"
            else:
                raise ValueError("declarative_html site requires torrents.list.selector")

        torrents = {
            "list_selector": list_selector,
            "fields": _project_compat_fields(torrents_obj.get("fields"), gaps, redacted_counter),
        }

        # RSS (dict-only rule spec; runtime string URLs were already stripped above)
        rss = None
        if isinstance(raw.get("rss"), dict):
            rss_obj = raw["rss"]
            rss = {
                "feed_path": sanitize_relative_path(str(rss_obj["feed_path"]), redacted_counter)
                if rss_obj.get("feed_path")
                else None,
                "preserve_params": [str(x) for x in rss_obj.get("preserve_params") or []],
                "credential_params": [str(x) for x in rss_obj.get("credential_params") or []],
                "expired_markers": [str(x) for x in rss_obj.get("expired_markers") or []],
                "fields": _project_compat_fields(rss_obj.get("fields"), gaps, redacted_counter),
            }
        elif protocol == "rss_feed" and search_paths:
            rss = {
                "feed_path": search_paths[0]["path"],
                "preserve_params": [],
                "credential_params": [] if public else ["passkey"],
                "expired_markers": [],
                "fields": {},
            }

        # Rate limit (preserving explicit 0)
        rl_obj = raw.get("rate_limit") if isinstance(raw.get("rate_limit"), dict) else {}

        def _pick_int(primary_k: str, fallback_k: str, default_v: int) -> int:
            if rl_obj.get(primary_k) is not None:
                return int(rl_obj[primary_k])
            if raw.get(fallback_k) is not None:
                return int(raw[fallback_k])
            return default_v

        rate_limit = {
            "interval_secs": _pick_int("interval_secs", "limit_interval", 60),
            "max_requests": _pick_int("max_requests", "limit_count", 15),
            "min_delay_secs": _pick_int("min_delay_secs", "limit_seconds", 2),
            "timeout_secs": _pick_int("timeout_secs", "timeout", 20),
        }

        promo_obj = raw.get("promotion_rules") if isinstance(raw.get("promotion_rules"), dict) else {}
        promotion_rules = {
            "default_download_percent": int(promo_obj["default_download_percent"])
            if promo_obj.get("default_download_percent") is not None
            else 100,
            "default_upload_percent": int(promo_obj["default_upload_percent"])
            if promo_obj.get("default_upload_percent") is not None
            else 100,
            "free_tags": [str(x) for x in promo_obj.get("free_tags") or []],
            "half_tags": [str(x) for x in promo_obj.get("half_tags") or []],
            "double_upload_tags": [str(x) for x in promo_obj.get("double_upload_tags") or []],
            "hr_tags": [str(x) for x in promo_obj.get("hr_tags") or []],
        }

        site_def = {
            "id": raw_id,
            "name": name,
            "domain": f"https://{primary_domain}/",
            "ext_domains": ext_domains,
            "public": public,
            "language": language,
            "encoding": encoding,
            "media_type": media_type,
            "protocol": protocol,
            "result_num": result_num,
            "login_path": login_path,
            "search": {
                "paths": search_paths,
                "params": search_params,
                "batch": batch,
                "imdbid_format": imdbid_format,
                "result_media_type": result_media_type,
            },
            "browse": browse,
            "category": category,
            "torrents": torrents,
            "rss": rss,
            "rate_limit": rate_limit,
            "promotion_rules": promotion_rules,
        }

        validate_site_definition(site_def, allow_test_invalid=allow_test_invalid)
    except (SecurityRejectionError, TemplateCompileError, ValidationError, ValueError) as exc:
        status = "rejected_security" if isinstance(exc, SecurityRejectionError) else "failed"
        return ConversionResult(
            source_file=source_file,
            site_id=raw_id,
            name=name or raw_id,
            source_format="compat-site-schema",
            framework=schema_name,
            access_type=access_type,
            language=language,
            protocol=protocol,
            auth_mode=auth_mode,
            status=status,
            reason=str(exc),
            redacted_count=redacted_counter[0],
            engine_gaps=sorted(set(gaps)),
        )

    unique_gaps = sorted(set(gaps))
    return ConversionResult(
        source_file=source_file,
        site_id=raw_id,
        name=name,
        source_format="compat-site-schema",
        framework=schema_name,
        access_type=access_type,
        language=language,
        protocol=protocol,
        auth_mode=auth_mode,
        status="ok_adapted" if unique_gaps else "ok_full",
        site=site_def,
        redacted_count=redacted_counter[0],
        engine_gaps=unique_gaps,
        domains=[primary_domain, *ext_domains],
    )


# ---------------------------------------------------------------------------
# Sanitized Compat-Site-Schema -> Unified Open-Source Cardigann YAML Converter
# ---------------------------------------------------------------------------

_DEFAULT_LOGIN_TEST_SELECTOR = "a[href*=usercp.php]"

_URL_EXTRACT_ATTRIBUTES: frozenset[str] = frozenset({"href", "src", "action", "data-href"})

# Matches query-parameter value extraction patterns such as `id=(\d+)`, `[?&]cat=([0-9]+)`,
# or `details\.php\?id=([^&#]+)` that map cleanly to Cardigann's `querystring` filter on URL attrs.
_HREF_QUERYSTRING_RE = re.compile(
    r"^(?:\^|\.\*\??)?(?:[A-Za-z0-9_./\\-]*?(?:\\\?|\[\?&\]\??|[?&]))?"
    r"([A-Za-z0-9_.-]+)="
    r"\((?:\\d(?:\+|\{\d+(?:,\d*)?\})|\[0-9\](?:\+|\{\d+(?:,\d*)?\})|\\w\+|"
    r"\[A-Za-z0-9_-\]\+|\[\^&\]\+|\[\^&#\]\+|\[\^&;\]\+|\[\^&\\s\]\+)\)"
    r"(?:\$|\.\*)?$"
)

# Official Jackett Cardigann `schema.json` FieldsBlock key constraints.
_JACKETT_STANDARD_FIELD_RE = re.compile(
    r"^(?:download|magnet|infohash|details|comments|title|description|category|categorydesc|"
    r"size|leechers|seeders|date|files|grabs|downloadvolumefactor|uploadvolumefactor|"
    r"minimumratio|minimumseedtime|imdb|imdbid|tmdbid|rageid|tvdbid|tvmazeid|traktid|"
    r"doubanid|poster|genre|year|author|booktitle|publisher|album|artist|label|track)"
    r"(?:_[A-Za-z0-9_]*)?$"
)
_JACKETT_SCRATCH_FIELD_RE = re.compile(r"^_[A-Za-z0-9-_]*$")
_JACKETT_MODIFIER_FIELD_RE = re.compile(
    r"^(?:(?:title|description)\|append|(?:category|categorydesc)\|(?:noappend|append))$"
)
_JACKETT_SEARCH_INPUT_KEY_RE = re.compile(r"^(?:\$raw|[A-Za-z0-9._\-\[\]]+)$")

# Official Jackett Cardigann `schema.json` SchemaRoot.properties.language enum.
_JACKETT_LANGUAGES: tuple[str, ...] = (
    "af", "af-ZA", "ar", "ar-AE", "ar-BH", "ar-DZ", "ar-EG", "ar-IQ", "ar-JO", "ar-KW",
    "ar-LB", "ar-LY", "ar-MA", "ar-OM", "ar-QA", "ar-SA", "ar-SY", "ar-TN", "ar-YE",
    "az", "az-AZ", "be", "be-BY", "bg", "bg-BG", "bs-BA", "ca", "ca-ES", "cs", "cs-CZ",
    "cy", "cy-GB", "da", "da-DK", "de", "de-AT", "de-CH", "de-DE", "de-LI", "de-LU",
    "dv", "dv-MV", "el", "el-GR", "en", "en-AU", "en-BZ", "en-CA", "en-CB", "en-GB",
    "en-IE", "en-JM", "en-NZ", "en-PH", "en-TT", "en-US", "en-ZA", "en-ZW", "eo", "es",
    "es-AR", "es-BO", "es-CL", "es-CO", "es-CR", "es-DO", "es-EC", "es-ES", "es-GT",
    "es-HN", "es-MX", "es-NI", "es-PA", "es-PE", "es-PR", "es-PY", "es-SV", "es-UY",
    "es-VE", "et", "et-EE", "eu", "eu-ES", "fa", "fa-IR", "fi", "fi-FI", "fo", "fo-FO",
    "fr", "fr-BE", "fr-CA", "fr-CH", "fr-FR", "fr-LU", "fr-MC", "gl", "gl-ES", "gu",
    "gu-IN", "he", "he-IL", "hi", "hi-IN", "hr", "hr-BA", "hr-HR", "hu", "hu-HU", "hy",
    "hy-AM", "id", "id-ID", "is", "is-IS", "it", "it-CH", "it-IT", "ja", "ja-JP", "ka",
    "ka-GE", "kk", "kk-KZ", "kn", "kn-IN", "ko", "ko-KR", "kok", "kok-IN", "ky", "ky-KG",
    "lt", "lt-LT", "lv", "lv-LV", "mi", "mi-NZ", "mk", "mk-MK", "mn", "mn-MN", "mr",
    "mr-IN", "ms", "ms-BN", "ms-MY", "mt", "mt-MT", "nb", "nb-NO", "nl", "nl-BE",
    "nl-NL", "nn-NO", "ns", "ns-ZA", "pa", "pa-IN", "pl", "pl-PL", "ps", "ps-AR", "pt",
    "pt-BR", "pt-PT", "qu", "qu-BO", "qu-EC", "qu-PE", "ro", "ro-RO", "ru", "ru-RU",
    "sa", "sa-IN", "se", "se-FI", "se-NO", "se-SE", "sk", "sk-SK", "sl", "sl-SI", "sq",
    "sq-AL", "sr-BA", "sr-SP", "sv", "sv-FI", "sv-SE", "sw", "sw-KE", "syr", "syr-SY",
    "ta", "ta-IN", "te", "te-IN", "th", "th-TH", "tl", "tl-PH", "tn", "tn-ZA", "tr",
    "tr-TR", "tt", "tt-RU", "ts", "uk", "uk-UA", "ur", "ur-PK", "uz", "uz-UZ", "vi",
    "vi-VN", "xh", "xh-ZA", "zh", "zh-CN", "zh-HK", "zh-MO", "zh-SG", "zh-TW", "zu",
    "zu-ZA",
)
_JACKETT_LANGUAGE_LOOKUP: dict[str, str] = {lang.lower(): lang for lang in _JACKETT_LANGUAGES}

# Official Jackett Cardigann `schema.json` IndexerCategories enum (76 Torznab categories).
_JACKETT_CATEGORIES: tuple[str, ...] = (
    "Console",
    "Console/NDS",
    "Console/PSP",
    "Console/Wii",
    "Console/XBox",
    "Console/XBox 360",
    "Console/Wiiware",
    "Console/XBox 360 DLC",
    "Console/PS3",
    "Console/Other",
    "Console/3DS",
    "Console/PS Vita",
    "Console/WiiU",
    "Console/XBox One",
    "Console/PS4",
    "Movies",
    "Movies/Foreign",
    "Movies/Other",
    "Movies/SD",
    "Movies/HD",
    "Movies/UHD",
    "Movies/BluRay",
    "Movies/3D",
    "Movies/DVD",
    "Movies/WEB-DL",
    "Audio",
    "Audio/MP3",
    "Audio/Video",
    "Audio/Audiobook",
    "Audio/Lossless",
    "Audio/Other",
    "Audio/Foreign",
    "PC",
    "PC/0day",
    "PC/ISO",
    "PC/Mac",
    "PC/Mobile-Other",
    "PC/Games",
    "PC/Mobile-iOS",
    "PC/Mobile-Android",
    "TV",
    "TV/WEB-DL",
    "TV/Foreign",
    "TV/SD",
    "TV/HD",
    "TV/UHD",
    "TV/Other",
    "TV/Sport",
    "TV/Anime",
    "TV/Documentary",
    "XXX",
    "XXX/DVD",
    "XXX/WMV",
    "XXX/XviD",
    "XXX/x264",
    "XXX/UHD",
    "XXX/Pack",
    "XXX/ImageSet",
    "XXX/Other",
    "XXX/SD",
    "XXX/WEB-DL",
    "Books",
    "Books/Mags",
    "Books/EBook",
    "Books/Comics",
    "Books/Technical",
    "Books/Other",
    "Books/Foreign",
    "Other",
    "Other/Misc",
    "Other/Hashed",
)
_JACKETT_CATEGORY_LOOKUP: dict[str, str] = {cat.lower(): cat for cat in _JACKETT_CATEGORIES}

# Standard Newznab / Torznab numeric category IDs -> Jackett IndexerCategories enum strings.
_TORZNAB_ID_TO_JACKETT_CAT: dict[str, str] = {
    "1000": "Console",
    "1010": "Console/NDS",
    "1020": "Console/PSP",
    "1030": "Console/Wii",
    "1040": "Console/XBox",
    "1050": "Console/XBox 360",
    "1060": "Console/Wiiware",
    "1070": "Console/XBox 360 DLC",
    "1080": "Console/PS3",
    "1090": "Console/Other",
    "1110": "Console/3DS",
    "1120": "Console/PS Vita",
    "1130": "Console/WiiU",
    "1140": "Console/XBox One",
    "1180": "Console/PS4",
    "2000": "Movies",
    "2010": "Movies/Foreign",
    "2020": "Movies/Other",
    "2030": "Movies/SD",
    "2040": "Movies/HD",
    "2045": "Movies/UHD",
    "2050": "Movies/BluRay",
    "2060": "Movies/3D",
    "2070": "Movies/DVD",
    "2080": "Movies/WEB-DL",
    "3000": "Audio",
    "3010": "Audio/MP3",
    "3020": "Audio/Video",
    "3030": "Audio/Audiobook",
    "3040": "Audio/Lossless",
    "3050": "Audio/Other",
    "3060": "Audio/Foreign",
    "4000": "PC",
    "4010": "PC/0day",
    "4020": "PC/ISO",
    "4030": "PC/Mac",
    "4040": "PC/Mobile-Other",
    "4050": "PC/Games",
    "4060": "PC/Mobile-iOS",
    "4070": "PC/Mobile-Android",
    "5000": "TV",
    "5010": "TV/WEB-DL",
    "5020": "TV/Foreign",
    "5030": "TV/SD",
    "5040": "TV/HD",
    "5045": "TV/UHD",
    "5050": "TV/Other",
    "5060": "TV/Sport",
    "5070": "TV/Anime",
    "5080": "TV/Documentary",
    "6000": "XXX",
    "6010": "XXX/DVD",
    "6020": "XXX/WMV",
    "6030": "XXX/XviD",
    "6040": "XXX/x264",
    "6045": "XXX/UHD",
    "6050": "XXX/Pack",
    "6060": "XXX/ImageSet",
    "6070": "XXX/Other",
    "6080": "XXX/SD",
    "6090": "XXX/WEB-DL",
    "7000": "Books",
    "7010": "Books/Mags",
    "7020": "Books/EBook",
    "7030": "Books/Comics",
    "7040": "Books/Technical",
    "7050": "Books/Other",
    "7060": "Books/Foreign",
    "8000": "Other",
    "8010": "Other/Misc",
    "8020": "Other/Hashed",
}

_COMPAT_CAT_ALIASES: dict[str, str] = {
    "movie": "Movies",
    "film": "Movies",
    "movies/4k": "Movies/UHD",
    "movies/2160p": "Movies/UHD",
    "movies/remux": "Movies/BluRay",
    "movies/bd": "Movies/BluRay",
    "movies/web": "Movies/WEB-DL",
    "movies/webdl": "Movies/WEB-DL",
    "music": "Audio",
    "audio/music": "Audio",
    "music/lossless": "Audio/Lossless",
    "music/flac": "Audio/Lossless",
    "music/mp3": "Audio/MP3",
    "music/mv": "Audio/Video",
    "music/video": "Audio/Video",
    "mv": "Audio/Video",
    "audiobook": "Audio/Audiobook",
    "series": "TV",
    "tv/series": "TV",
    "tv/drama": "TV",
    "tv/4k": "TV/UHD",
    "tv/2160p": "TV/UHD",
    "tv/web": "TV/WEB-DL",
    "tv/webdl": "TV/WEB-DL",
    "anime": "TV/Anime",
    "animation": "TV/Anime",
    "movies/anime": "TV/Anime",
    "documentary": "TV/Documentary",
    "doc": "TV/Documentary",
    "sport": "TV/Sport",
    "sports": "TV/Sport",
    "ebook": "Books/EBook",
    "comics": "Books/Comics",
    "manga": "Books/Comics",
    "game": "PC/Games",
    "games": "PC/Games",
    "software": "PC/0day",
    "app": "PC/0day",
    "apps": "PC/0day",
    "adult": "XXX",
}

_STRFTIME_TO_CARDIGANN_TOKENS: tuple[tuple[str, str], ...] = (
    ("%Y", "yyyy"),
    ("%y", "yy"),
    ("%m", "MM"),
    ("%d", "dd"),
    ("%H", "HH"),
    ("%I", "hh"),
    ("%M", "mm"),
    ("%S", "ss"),
    ("%p", "tt"),
    ("%B", "MMMM"),
    ("%b", "MMM"),
    ("%A", "dddd"),
    ("%a", "ddd"),
    ("%z", "zzz"),
    ("%Z", "zzz"),
    ("%%", "%"),
)

_GO_TIME_TO_CARDIGANN_TOKENS: tuple[tuple[str, str], ...] = (
    ("2006", "yyyy"),
    ("January", "MMMM"),
    ("Jan", "MMM"),
    ("Monday", "dddd"),
    ("Mon", "ddd"),
    ("-07:00", "zzz"),
    ("-0700", "zzz"),
    ("MST", "zzz"),
    ("06", "yy"),
    ("01", "MM"),
    ("02", "dd"),
    ("15", "HH"),
    ("03", "hh"),
    ("04", "mm"),
    ("05", "ss"),
    ("PM", "tt"),
)

_POSITIONAL_CSS_PSEUDO_RE = re.compile(
    r":(?:first|last|nth|nth-last)-(?:child|of-type)\b",
    re.IGNORECASE,
)


def _has_top_level_alternation(pattern: str) -> bool:
    depth = 0
    in_class = False
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\":
            i += 2
            continue
        if in_class:
            if ch == "]":
                in_class = False
            i += 1
            continue
        if ch == "[":
            in_class = True
        elif ch == "(":
            depth += 1
        elif ch == ")" and depth > 0:
            depth -= 1
        elif ch == "|" and depth == 0:
            return True
        i += 1
    return False


def _ends_with_unescaped_dollar(pattern: str) -> bool:
    if not pattern.endswith("$"):
        return False
    backslashes = 0
    i = len(pattern) - 2
    while i >= 0 and pattern[i] == "\\":
        backslashes += 1
        i -= 1
    return (backslashes % 2) == 0


def _re_search_to_re_replace(pattern: str, group: int) -> dict[str, Any]:
    """Translates compat `re_search(pattern, group)` into Cardigann `re_replace` capture extraction."""
    flags = "s"
    body = pattern
    m_flags = re.match(r"^\(\?([imsx-]+)\)", body)
    if m_flags:
        raw_flags = m_flags.group(1)
        body = body[m_flags.end() :]
        merged = []
        for ch in raw_flags:
            if ch not in merged and ch != "-":
                merged.append(ch)
        if "s" not in merged:
            merged.append("s")
        flags = "".join(merged)

    anchored_start = body.startswith("^")
    if anchored_start:
        body = body[1:]
    anchored_end = _ends_with_unescaped_dollar(body)
    if anchored_end:
        body = body[:-1]

    if group == 0:
        inner = f"({body})"
        replacement = "$1"
    else:
        inner = f"(?:{body})" if _has_top_level_alternation(body) else body
        replacement = f"${group}"

    prefix = "^" if anchored_start else ("" if body.startswith(".*") else ".*?")
    suffix = "$" if anchored_end else ("" if body.endswith(".*") or body.endswith(".*?") else ".*")
    return {
        "name": "re_replace",
        "args": [f"(?{flags}){prefix}{inner}{suffix}", replacement],
    }


def _normalize_cardigann_dateparse_format(raw_fmt: str) -> str | None:
    """Normalizes a compat date format string to Jackett `dateparse` format (strictly digit-free)."""
    fmt = raw_fmt.strip()
    if not fmt or len(fmt.encode("utf-8")) > MAX_FILTER_ARG_BYTES or has_control_chars(fmt):
        return None
    if contains_credential_literal(fmt):
        return None
    if "%" in fmt:
        for src, dst in _STRFTIME_TO_CARDIGANN_TOKENS:
            fmt = fmt.replace(src, dst)
    elif re.search(r"\d", fmt):
        for src, dst in _GO_TIME_TO_CARDIGANN_TOKENS:
            fmt = fmt.replace(src, dst)
    # Official Jackett schema.json rejects any digit in `dateparse` args
    if not fmt or re.search(r"\d", fmt) or len(fmt.encode("utf-8")) > MAX_FILTER_ARG_BYTES:
        return None
    return fmt


def _extract_raw_dateparse_arg(raw_flt: Any) -> str | None:
    if not isinstance(raw_flt, dict):
        return None
    args = raw_flt.get("args")
    if isinstance(args, list):
        for item in args:
            if isinstance(item, str) and item.strip():
                return item.strip()
        return None
    if isinstance(args, str) and args.strip():
        return args.strip()
    fmt = raw_flt.get("format")
    if isinstance(fmt, str) and fmt.strip():
        return fmt.strip()
    return None


def _compat_filter_to_cardigann(
    flt: dict[str, Any],
    *,
    raw_flt: Any = None,
    attribute: str | None = None,
    warnings: list[str] | None = None,
) -> dict[str, Any]:
    name = flt["name"]
    if name == "re_search":
        pat = str(flt["pattern"])
        grp = int(flt.get("group", 0))
        attr_lower = (attribute or "").strip().lower()
        if attr_lower in _URL_EXTRACT_ATTRIBUTES and grp == 1:
            m_qs = _HREF_QUERYSTRING_RE.match(pat)
            if m_qs:
                param_key = m_qs.group(1)
                if not is_credential_param_name(param_key) and param_key.lower() not in SENSITIVE_QUERY_KEYS:
                    return {"name": "querystring", "args": param_key}
        return _re_search_to_re_replace(pat, grp)
    if name == "replace":
        return {"name": "replace", "args": [flt["from"], flt["to"]]}
    if name == "split":
        return {"name": "split", "args": [flt["separator"], flt["index"]]}
    if name == "strip":
        return {"name": "trim"}
    if name == "append_left":
        return {"name": "prepend", "args": flt["prefix"]}
    if name == "append_right":
        return {"name": "append", "args": flt["suffix"]}
    if name == "query_string":
        return {"name": "querystring", "args": flt["key"]}
    if name == "date_parse":
        raw_fmt = _extract_raw_dateparse_arg(raw_flt)
        if raw_fmt is not None:
            norm_fmt = _normalize_cardigann_dateparse_format(raw_fmt)
            if norm_fmt is not None:
                return {"name": "dateparse", "args": norm_fmt}
            if warnings is not None:
                warnings.append("cardigann_export_dateparse_format_fallback_fuzzytime")
        return {"name": "fuzzytime"}
    if name == "lowercase":
        return {"name": "tolower"}
    if name == "uppercase":
        return {"name": "toupper"}
    return {"name": name}


def _normalize_cardigann_language(raw_lang: str | None) -> str:
    lang = str(raw_lang or "zh").strip().replace("_", "-")
    lower = lang.lower()
    if lower == "zh":
        return "zh-CN"
    if lower == "en":
        return "en-US"
    if lower in _JACKETT_LANGUAGE_LOOKUP:
        return _JACKETT_LANGUAGE_LOOKUP[lower]
    prefix = lower.split("-", 1)[0]
    if prefix in _JACKETT_LANGUAGE_LOOKUP:
        return _JACKETT_LANGUAGE_LOOKUP[prefix]
    return "en-US"


def _infer_jackett_category_from_desc(desc: str | None, family: str) -> str:
    d = (desc or "").strip().lower()
    if not d:
        return family

    if family == "Movies":
        if any(k in d for k in ("uhd", "2160p")) or re.search(r"\b4k\b", d):
            return "Movies/UHD"
        if any(k in d for k in ("blu-ray", "bluray", "bdmv", "bdrip", "remux")):
            return "Movies/BluRay"
        if re.search(r"\b3d\b", d):
            return "Movies/3D"
        if any(k in d for k in ("web-dl", "webdl", "webrip")):
            return "Movies/WEB-DL"
        if re.search(r"\bdvd\b", d):
            return "Movies/DVD"
        if any(k in d for k in ("1080p", "720p", "高清")) or re.search(r"\bhd\b", d):
            return "Movies/HD"
        if "标清" in d or re.search(r"\bsd\b", d):
            return "Movies/SD"
        if any(k in d for k in ("foreign", "外语")):
            return "Movies/Foreign"
        return "Movies"

    if family == "TV":
        if any(k in d for k in ("anime", "animation", "动漫", "动画")):
            return "TV/Anime"
        if any(k in d for k in ("documentary", "纪录片", "记录片")) or re.search(r"\bdoc\b", d):
            return "TV/Documentary"
        if any(k in d for k in ("sport", "体育", "运动")):
            return "TV/Sport"
        if any(k in d for k in ("uhd", "2160p")) or re.search(r"\b4k\b", d):
            return "TV/UHD"
        if any(k in d for k in ("web-dl", "webdl", "webrip")):
            return "TV/WEB-DL"
        if any(k in d for k in ("1080p", "720p", "高清")) or re.search(r"\bhd\b", d):
            return "TV/HD"
        if "标清" in d or re.search(r"\bsd\b", d):
            return "TV/SD"
        if any(k in d for k in ("foreign", "外语")):
            return "TV/Foreign"
        return "TV"

    if family == "Audio":
        if any(k in d for k in ("music video", "concert", "演唱会", "音乐视频")) or re.search(r"\bmv\b", d):
            return "Audio/Video"
        if any(k in d for k in ("lossless", "flac", "ape", "wav", "dsd", "无损")):
            return "Audio/Lossless"
        if "mp3" in d:
            return "Audio/MP3"
        if any(k in d for k in ("audiobook", "有声")):
            return "Audio/Audiobook"
        return "Audio"

    return family


def _resolve_jackett_category(raw_cat: Any, desc: str | None, bucket_default: str) -> str:
    """Resolves a compat category entry into a valid Jackett `IndexerCategories` string enum."""
    c = str(raw_cat).strip() if raw_cat is not None else ""
    if c and c.lower() not in ("none", "null"):
        cl = c.lower()
        if cl in _JACKETT_CATEGORY_LOOKUP:
            return _JACKETT_CATEGORY_LOOKUP[cl]
        if c.isdigit():
            if c in _TORZNAB_ID_TO_JACKETT_CAT:
                mapped = _TORZNAB_ID_TO_JACKETT_CAT[c]
                if c.endswith("000") and mapped in ("Movies", "TV", "Audio"):
                    return _infer_jackett_category_from_desc(desc, mapped)
                return mapped
            return _infer_jackett_category_from_desc(desc, bucket_default)
        if cl in _COMPAT_CAT_ALIASES:
            aliased = _COMPAT_CAT_ALIASES[cl]
            if aliased in ("Movies", "TV", "Audio"):
                return _infer_jackett_category_from_desc(desc, aliased)
            return aliased
    return _infer_jackett_category_from_desc(desc, bucket_default)


def _map_compat_field_name_to_cardigann(
    fname: str,
    all_fnames: set[str],
    used_names: set[str],
) -> str:
    """Maps a compat field name onto a Jackett `schema.json` FieldsBlock-compliant field key."""
    if fname == "date_added" and "date" not in all_fnames and "date" not in used_names:
        return "date"
    if (
        fname == "date_elapsed"
        and "date" not in all_fnames
        and "date_added" not in all_fnames
        and "date" not in used_names
    ):
        return "date"
    if fname == "page_url" and "details" not in all_fnames and "details" not in used_names:
        return "details"
    # Jackett FieldsBlock oneOf forbids emitting both `category` and `categorydesc`.
    if fname == "categorydesc" and "category" in all_fnames:
        candidate = "_categorydesc"
    elif (
        _JACKETT_STANDARD_FIELD_RE.match(fname)
        or _JACKETT_SCRATCH_FIELD_RE.match(fname)
        or _JACKETT_MODIFIER_FIELD_RE.match(fname)
    ):
        candidate = fname
    else:
        safe = re.sub(r"[^A-Za-z0-9_-]", "_", fname).lstrip("_")
        candidate = f"_{safe}" if safe else "_field"

    if candidate not in used_names:
        return candidate
    base = candidate if candidate.startswith("_") else f"_{candidate}"
    suffix = 2
    while f"{base}_{suffix}" in used_names:
        suffix += 1
    return f"{base}_{suffix}"


def _rewrite_template_ast_field_refs(node: dict[str, Any], rename_map: dict[str, str]) -> dict[str, Any]:
    kind = node["kind"]
    if kind == "literal":
        return dict(node)
    if kind == "field_ref":
        f = node["field"]
        return {"kind": "field_ref", "field": rename_map.get(f, f)}
    if kind == "concat":
        return {
            "kind": "concat",
            "parts": [_rewrite_template_ast_field_refs(p, rename_map) for p in node["parts"]],
        }
    if kind == "coalesce":
        return {
            "kind": "coalesce",
            "choices": [_rewrite_template_ast_field_refs(c, rename_map) for c in node["choices"]],
        }
    if kind == "if_non_empty":
        f = node["field"]
        return {
            "kind": "if_non_empty",
            "field": rename_map.get(f, f),
            "then_branch": _rewrite_template_ast_field_refs(node["then_branch"], rename_map),
            "else_branch": (
                _rewrite_template_ast_field_refs(node["else_branch"], rename_map)
                if node.get("else_branch") is not None
                else None
            ),
        }
    if kind == "filter":
        return {
            "kind": "filter",
            "expr": _rewrite_template_ast_field_refs(node["expr"], rename_map),
            "filter": dict(node["filter"]),
        }
    return dict(node)


def _append_css_positional_pseudo(selector: str, pseudo: str) -> str | None:
    parts = [part.strip() for part in selector.split(",") if part.strip()]
    if not parts:
        return None
    if any(_POSITIONAL_CSS_PSEUDO_RE.search(part) for part in parts):
        return None
    return ", ".join(f"{part}{pseudo}" for part in parts)


def _apply_compat_index_and_contents(
    c_spec: dict[str, Any],
    orig_spec: Any,
    out_name: str,
    warnings: list[str],
    conversions: list[dict[str, Any]],
) -> None:
    """Translates compat `index` and `contents` into Cardigann CSS/filters with explicit conversion records."""
    if not isinstance(orig_spec, dict):
        return

    if orig_spec.get("index") is not None:
        raw_idx = int(orig_spec["index"])
        if raw_idx != 0:
            sel = c_spec.get("selector")
            if raw_idx == -1:
                pseudo = ":last-of-type"
                strategy = "css_last_of_type_approx"
                warn_code = "cardigann_export_field_negative_index_translated"
            elif raw_idx < -1:
                pseudo = f":nth-last-of-type({abs(raw_idx)})"
                strategy = "css_nth_last_of_type_approx"
                warn_code = "cardigann_export_field_negative_index_translated"
            else:
                pseudo = f":nth-of-type({raw_idx + 1})"
                strategy = "css_nth_of_type_approx"
                warn_code = "cardigann_export_field_positive_index_translated"

            rewritten = _append_css_positional_pseudo(sel, pseudo) if isinstance(sel, str) else None
            if rewritten is not None:
                c_spec["selector"] = rewritten
                warnings.append(warn_code)
                conversions.append({
                    "field": out_name,
                    "source_key": "index",
                    "source_value": raw_idx,
                    "strategy": strategy,
                    "lossless": False,
                    "translated_selector": rewritten,
                })
            else:
                warnings.append(
                    "cardigann_export_field_negative_index_untranslated"
                    if raw_idx < 0
                    else "cardigann_export_field_positive_index_untranslated"
                )
                conversions.append({
                    "field": out_name,
                    "source_key": "index",
                    "source_value": raw_idx,
                    "strategy": "untranslated_index_preserved_selector",
                    "lossless": False,
                })

    if orig_spec.get("contents") is not None:
        raw_contents = int(orig_spec["contents"])
        existing_filters = list(c_spec.get("filters") or [])
        if raw_contents == -1:
            prepended: list[dict[str, Any]] = [
                {"name": "trim"},
                {"name": "re_replace", "args": [r"(?s)^.*\n", ""]},
                {"name": "trim"},
            ]
            if existing_filters and existing_filters[0] == {"name": "trim"}:
                existing_filters = existing_filters[1:]
            c_spec["filters"] = prepended + existing_filters
            warnings.append("cardigann_export_field_negative_contents_translated")
            conversions.append({
                "field": out_name,
                "source_key": "contents",
                "source_value": raw_contents,
                "strategy": "trailing_line_re_replace_approx",
                "lossless": False,
            })
        elif raw_contents == 0:
            prepended = [
                {"name": "trim"},
                {"name": "re_replace", "args": [r"(?s)\n.*$", ""]},
                {"name": "trim"},
            ]
            if existing_filters and existing_filters[0] == {"name": "trim"}:
                existing_filters = existing_filters[1:]
            c_spec["filters"] = prepended + existing_filters
            warnings.append("cardigann_export_field_contents_translated")
            conversions.append({
                "field": out_name,
                "source_key": "contents",
                "source_value": raw_contents,
                "strategy": "leading_line_re_replace_approx",
                "lossless": False,
            })
        else:
            warnings.append("cardigann_export_field_contents_unsupported")
            conversions.append({
                "field": out_name,
                "source_key": "contents",
                "source_value": raw_contents,
                "strategy": "unsupported_contents_index",
                "lossless": False,
            })


def _extract_login_test_selector(raw: Any) -> str:
    """Returns a sanitized login.test selector from raw input, or the default Jackett selector."""
    candidate: str | None = None
    if isinstance(raw, dict):
        login_obj = raw.get("login")
        if isinstance(login_obj, dict):
            test_obj = login_obj.get("test")
            if isinstance(test_obj, dict) and test_obj.get("selector"):
                candidate = str(test_obj["selector"]).strip()
        if not candidate and raw.get("login_test_selector"):
            candidate = str(raw["login_test_selector"]).strip()
    if (
        candidate
        and len(candidate.encode("utf-8")) <= 512
        and not has_control_chars(candidate)
        and not contains_credential_literal(candidate)
    ):
        return candidate
    return _DEFAULT_LOGIN_TEST_SELECTOR


def _translate_param_placeholders(val: str) -> str:
    out = val
    for src, dst in _PARAM_PLACEHOLDER_MAP:
        out = out.replace(src, dst)
    # Neutralize any remaining `{search_mode}` style placeholders into safe empty defaults
    out = re.sub(r"\{[a-z0-9_]+\}", "", out)
    return out


def convert_compat_to_cardigann(
    raw: Any,
    *,
    source_file: str,
    allow_test_invalid: bool = False,
) -> CardigannExportResult:
    """Translates a sanitized compat-site-schema rule into open-source Cardigann v11/v12 YAML.

    Enforces strict SSRF HTTPS public-domain checks, strips all runtime user credentials,
    validates templates/regexes, cleanly skips inputs requiring specialized non-declarative
    API adapters (emitting `skip_reason="requires_api_adapter"` instead of empty HTML skeletons),
    conforms to official Jackett `schema.json`, and runs `scan_output_redlines()` on the emitted YAML.
    """
    if isinstance(raw, dict):
        raw_parser = str(raw.get("parser") or "").strip()
        if raw_parser and raw_parser.lower() not in _DECLARATIVE_COMPAT_PARSERS:
            redacted_counter = [0]
            _strip_runtime_user_fields(raw, redacted_counter)
            raw_id = str(raw.get("id", "")).strip().lower() or "unknown"
            name = str(raw.get("name", "")).strip() or raw_id
            try:
                primary_domain, ext_domains, dom_gaps = _extract_compat_domains(
                    raw, allow_test_invalid=allow_test_invalid
                )
            except (SecurityRejectionError, ValueError) as exc:
                return CardigannExportResult(
                    source_file=source_file,
                    site_id=raw_id,
                    name=name,
                    status="rejected_security" if isinstance(exc, SecurityRejectionError) else "failed",
                    reason=str(exc),
                    redacted_count=redacted_counter[0],
                )
            proto_info = _COMPAT_PARSER_TO_PROTOCOL.get(raw_parser.lower())
            warnings = list(dom_gaps)
            if proto_info and proto_info[1]:
                warnings.append(proto_info[1])
            return CardigannExportResult(
                source_file=source_file,
                site_id=raw_id,
                name=name,
                status="skipped",
                skip_reason=SKIP_REASON_REQUIRES_API_ADAPTER,
                reason=(
                    f"{SKIP_REASON_REQUIRES_API_ADAPTER}: specialized non-declarative parser "
                    f"'{raw_parser}' cannot be exported as a declarative Cardigann YAML rule"
                ),
                redacted_count=redacted_counter[0],
                warnings=sorted(set(warnings)),
                domains=[primary_domain, *ext_domains],
            )

    conv = convert_compat_site(raw, source_file=source_file, allow_test_invalid=allow_test_invalid)
    if conv.site is None:
        return CardigannExportResult(
            source_file=source_file,
            site_id=conv.site_id,
            name=conv.name,
            status=conv.status,
            reason=conv.reason,
            redacted_count=conv.redacted_count,
            warnings=list(conv.engine_gaps),
            domains=list(conv.domains),
        )

    site = conv.site
    warnings = list(conv.engine_gaps)
    conversions: list[dict[str, Any]] = []
    raw_fields = (
        raw.get("torrents", {}).get("fields", {})
        if isinstance(raw, dict) and isinstance(raw.get("torrents"), dict)
        else {}
    )

    # 1) Links & legacy links
    links = [site["domain"]]
    legacy_links = [f"https://{d}/" for d in site.get("ext_domains", [])]

    # 2) Caps: categorymappings (preserving cross-bucket shared IDs) & aligned modes
    cat = site.get("category") or {}
    categorymappings: list[dict[str, Any]] = []
    seen_pairs: set[tuple[str, str]] = set()
    bucket_ids: dict[str, list[str]] = {"movie": [], "tv": [], "music": []}

    def _add_cat_bucket(entries: list[dict[str, Any]], bucket_key: str, default_cat: str) -> None:
        for item in entries:
            cid = str(item["id"]).strip()
            if cid not in bucket_ids[bucket_key]:
                bucket_ids[bucket_key].append(cid)
            resolved_cat = _resolve_jackett_category(item.get("cat"), item.get("desc"), default_cat)
            pair = (cid, resolved_cat)
            if pair in seen_pairs:
                continue
            seen_pairs.add(pair)
            mapping: dict[str, Any] = {
                "id": cid,
                "cat": resolved_cat,
            }
            if item.get("desc"):
                mapping["desc"] = item["desc"]
            categorymappings.append(mapping)

    _add_cat_bucket(cat.get("movie") or [], "movie", "Movies")
    _add_cat_bucket(cat.get("tv") or [], "tv", "TV")
    _add_cat_bucket(cat.get("music") or [], "music", "Audio")

    has_imdbid = bool(site["search"].get("imdbid_format"))
    modes: dict[str, list[str]] = {"search": ["q"]}
    emitted_cats = [str(m["cat"]) for m in categorymappings]
    if any(c == "Movies" or c.startswith("Movies/") for c in emitted_cats):
        modes["movie-search"] = ["q", "imdbid"] if has_imdbid else ["q"]
    if any(c == "TV" or c.startswith("TV/") for c in emitted_cats):
        modes["tv-search"] = ["q", "imdbid"] if has_imdbid else ["q"]
    if any(c == "Audio" or c.startswith("Audio/") for c in emitted_cats):
        modes["music-search"] = ["q"]
    if any(c == "Books" or c.startswith("Books/") for c in emitted_cats):
        modes["book-search"] = ["q"]

    # 3) Search paths (binding typed movie/tv/music paths to their categories) & inputs
    raw_search_paths = site["search"].get("paths") or []
    typed_path_buckets = {
        p.get("media_type")
        for p in raw_search_paths
        if p.get("media_type") in ("movie", "tv", "music")
    }
    other_buckets = {"movie", "tv", "music"} - typed_path_buckets
    other_bucket_id_set = {cid for b in other_buckets for cid in bucket_ids.get(b, [])}
    exclusive_typed_ids: list[str] = []
    for b in ("movie", "tv", "music"):
        if b in typed_path_buckets:
            for cid in bucket_ids.get(b, []):
                if cid not in other_bucket_id_set and cid not in exclusive_typed_ids:
                    exclusive_typed_ids.append(cid)
    all_cat_id_set = {cid for ids in bucket_ids.values() for cid in ids}

    search_paths: list[dict[str, Any]] = []
    for p in raw_search_paths:
        sp: dict[str, Any] = {"path": p["path"]}
        if p.get("method") and p["method"] != "get":
            sp["method"] = p["method"]
        mt = str(p.get("media_type") or "all")
        if mt in ("movie", "tv", "music"):
            mt_ids = bucket_ids.get(mt) or []
            if mt_ids:
                sp["categories"] = list(mt_ids)
            else:
                warnings.append(f"cardigann_export_typed_path_missing_categories_{mt}")
        elif exclusive_typed_ids and set(exclusive_typed_ids) < all_cat_id_set:
            sp["categories"] = ["!", *exclusive_typed_ids]
        if conv.protocol == "rss_feed":
            sp["response"] = {"type": "xml"}
        elif conv.protocol in ("rest_api_key_v1", "rest_token_v1", "csrf_session_v1", "peer_go_v1", "open_json_v1"):
            sp["response"] = {"type": "json"}
        search_paths.append(sp)
    if not search_paths and site.get("browse") and site["browse"].get("path"):
        search_paths.append({"path": _translate_param_placeholders(site["browse"]["path"])})

    # 4) Sanitized settings & login (zero credentials; login.test always emits path + selector)
    settings: list[dict[str, Any]] = []
    login_block: dict[str, Any] | None = None
    test_selector = _extract_login_test_selector(raw)
    raw_login_test = (
        raw.get("login", {}).get("test")
        if isinstance(raw, dict) and isinstance(raw.get("login"), dict) and isinstance(raw.get("login", {}).get("test"), dict)
        else None
    )
    if not site["public"]:
        if conv.protocol in ("rest_api_key_v1", "peer_go_v1"):
            settings.append({"name": "apikey", "type": "text", "label": "API Key"})
            if site.get("login_path"):
                login_block = {"method": "get", "path": site["login_path"]}
        elif conv.protocol == "rest_token_v1":
            settings.append({"name": "token", "type": "text", "label": "Access Token"})
            if site.get("login_path"):
                login_block = {"method": "get", "path": site["login_path"]}
        else:
            settings.append({"name": "cookie", "type": "text", "label": "Cookie"})
            test_path = site.get("login_path") or (
                search_paths[0]["path"] if search_paths else "index.php"
            )
            login_block = {
                "method": "cookie",
                "inputs": {"cookie": "{{ .Config.cookie }}"},
                "test": {
                    "path": test_path,
                    "selector": test_selector,
                },
            }
        if login_block is not None and raw_login_test is not None and "test" not in login_block:
            if raw_login_test.get("path"):
                try:
                    rt_path = sanitize_relative_path(str(raw_login_test["path"]))
                except SecurityRejectionError as exc:
                    return CardigannExportResult(
                        source_file=source_file,
                        site_id=site["id"],
                        name=site["name"],
                        status="rejected_security",
                        reason=str(exc),
                        redacted_count=conv.redacted_count,
                        warnings=sorted(set(warnings)),
                        domains=list(conv.domains),
                    )
            else:
                rt_path = site.get("login_path") or (
                    search_paths[0]["path"] if search_paths else "index.php"
                )
            login_block["test"] = {
                "path": rt_path,
                "selector": test_selector,
            }

    inputs: dict[str, Any] = {}
    if cat.get("param"):
        inputs["$raw"] = "{{ range .Categories }}&" + str(cat["param"]) + "={{.}}{{end}}"
    elif cat.get("field") and _JACKETT_SEARCH_INPUT_KEY_RE.match(str(cat["field"])):
        delim = str(cat.get("delimiter") or ",")
        inputs[str(cat["field"])] = '{{ join .Categories "' + delim.replace('"', "") + '" }}'
    elif categorymappings:
        inputs["$raw"] = "{{ range .Categories }}cat{{.}}=1&{{end}}"

    for pk, pv in sorted((site["search"].get("params") or {}).items()):
        if not _JACKETT_SEARCH_INPUT_KEY_RE.match(pk):
            warnings.append("cardigann_export_non_schema_input_key_skipped")
            continue
        if pk == cat.get("field") and pk in inputs:
            # Preserve keyword + category field expression
            inputs[pk] = _translate_param_placeholders(pv) + " " + str(inputs[pk])
        else:
            inputs[pk] = _translate_param_placeholders(pv)

    # 5) Rows & fields (strict Jackett FieldsBlock compliance + template ref rewriting)
    site_fields = site["torrents"].get("fields") or {}
    # Preserve raw field order when available (so helper fields precede templates) and put `remove` fields last
    raw_order = [k for k in raw_fields if k in site_fields] if isinstance(raw_fields, dict) else []
    ordered_fnames = raw_order + [k for k in site_fields if k not in raw_order]
    ordered_fnames = [k for k in ordered_fnames if not site_fields[k].get("remove")] + [
        k for k in ordered_fnames if site_fields[k].get("remove")
    ]
    all_fnames = set(site_fields.keys())
    field_rename_map: dict[str, str] = {}
    used_out_names: set[str] = set()
    for fname in ordered_fnames:
        out_name = _map_compat_field_name_to_cardigann(fname, all_fnames, used_out_names)
        field_rename_map[fname] = out_name
        used_out_names.add(out_name)

    cardigann_fields: dict[str, Any] = {}
    for fname in ordered_fnames:
        fspec = site_fields[fname]
        out_name = field_rename_map[fname]
        c_spec: dict[str, Any] = {}
        if fspec.get("selector"):
            c_spec["selector"] = fspec["selector"]
        elif fspec.get("selectors"):
            c_spec["selector"] = ", ".join(fspec["selectors"])
            if len(fspec["selectors"]) > 1:
                warnings.append("cardigann_export_multi_selectors_joined")
        if fspec.get("attribute"):
            c_spec["attribute"] = fspec["attribute"]
        if fspec.get("remove"):
            c_spec["remove"] = fspec["remove"]
        if fspec.get("case_map"):
            # Jackett evaluates `case` selectors in order; always place wildcard `*` last.
            ordered_case = {k: v for k, v in fspec["case_map"].items() if k != "*"}
            if "*" in fspec["case_map"]:
                ordered_case["*"] = fspec["case_map"]["*"]
            c_spec["case"] = ordered_case

        # Translate original Jinja `text` / AST into Cardigann Go template with renamed .Result refs
        orig_spec = raw_fields.get(fname) if isinstance(raw_fields, dict) else None
        if isinstance(orig_spec, dict) and orig_spec.get("text") is not None:
            ast = compile_jinja_template(str(orig_spec["text"]))
            ast = _rewrite_template_ast_field_refs(ast, field_rename_map)
            c_spec["text"] = _render_ast_to_go_template(ast)
        elif fspec.get("template") is not None:
            ast = _rewrite_template_ast_field_refs(fspec["template"], field_rename_map)
            c_spec["text"] = _render_ast_to_go_template(ast)

        raw_filters = orig_spec.get("filters") if isinstance(orig_spec, dict) and isinstance(orig_spec.get("filters"), list) else []
        if fspec.get("filters"):
            c_spec["filters"] = [
                _compat_filter_to_cardigann(
                    f,
                    raw_flt=raw_filters[idx] if idx < len(raw_filters) else None,
                    attribute=fspec.get("attribute"),
                    warnings=warnings,
                )
                for idx, f in enumerate(fspec["filters"])
            ]

        _apply_compat_index_and_contents(c_spec, orig_spec, out_name, warnings, conversions)

        if c_spec:
            cardigann_fields[out_name] = c_spec

    # Ensure Jackett FieldsBlock required fields (`title`, `size`, `seeders`, `category` XOR `categorydesc`,
    # and at least one of `download`/`magnet`/`infohash`) without overwriting user-defined fields.
    if "title" not in cardigann_fields:
        if conv.protocol == "rss_feed":
            cardigann_fields["title"] = {"selector": "title"}
        elif conv.protocol in ("rest_api_key_v1", "rest_token_v1", "csrf_session_v1", "peer_go_v1", "open_json_v1"):
            cardigann_fields["title"] = {"selector": "name"}
        else:
            cardigann_fields["title"] = {"selector": "a"}
        warnings.append("cardigann_export_synthesized_field_title")

    if not any(k in cardigann_fields for k in ("download", "magnet", "infohash")):
        if conv.protocol == "rss_feed":
            cardigann_fields["download"] = {"selector": "enclosure", "attribute": "url"}
        elif conv.protocol in ("rest_api_key_v1", "rest_token_v1", "csrf_session_v1", "peer_go_v1", "open_json_v1"):
            cardigann_fields["download"] = {"selector": "download"}
        else:
            cardigann_fields["download"] = {"selector": 'a[href*="download"]', "attribute": "href"}
        warnings.append("cardigann_export_synthesized_field_download")

    if "size" not in cardigann_fields:
        cardigann_fields["size"] = {"text": 0}
        warnings.append("cardigann_export_synthesized_field_size")

    if "seeders" not in cardigann_fields:
        cardigann_fields["seeders"] = {"text": 1}
        warnings.append("cardigann_export_synthesized_field_seeders")

    if "category" not in cardigann_fields and "categorydesc" not in cardigann_fields:
        if categorymappings:
            cardigann_fields["category"] = {"text": str(categorymappings[0]["id"])}
        else:
            cardigann_fields["categorydesc"] = {"text": "Other"}
        warnings.append("cardigann_export_synthesized_field_category")

    rows_block: dict[str, Any] = {}
    if site["torrents"].get("list_selector"):
        rows_block["selector"] = site["torrents"]["list_selector"]
    elif conv.protocol == "rss_feed":
        rows_block["selector"] = "rss > channel > item"
    else:
        rows_block["selector"] = "data"

    lang = _normalize_cardigann_language(site.get("language"))

    cardigann_doc: dict[str, Any] = {
        "id": site["id"],
        "name": site["name"],
        "description": f"{site['name']} ({conv.framework}, sanitized declarative rule)",
        "language": lang,
        "type": "public" if site["public"] else "private",
        "encoding": site.get("encoding") or "UTF-8",
        "links": links,
    }
    if legacy_links:
        cardigann_doc["legacylinks"] = legacy_links
    if site.get("rate_limit") and site["rate_limit"].get("min_delay_secs", 0) > 2:
        cardigann_doc["requestDelay"] = site["rate_limit"]["min_delay_secs"]
    cardigann_doc["caps"] = {
        "categorymappings": categorymappings,
        "modes": modes,
    }
    if settings:
        cardigann_doc["settings"] = settings
    if login_block is not None:
        cardigann_doc["login"] = login_block
    cardigann_doc["search"] = {
        "paths": search_paths,
        "inputs": inputs,
        "rows": rows_block,
        "fields": cardigann_fields,
    }

    yaml_text = yaml.safe_dump(
        cardigann_doc,
        sort_keys=False,
        allow_unicode=True,
        default_flow_style=False,
    )
    redline_hits = scan_output_redlines(yaml_text, parsed_obj=cardigann_doc)
    if redline_hits:
        return CardigannExportResult(
            source_file=source_file,
            site_id=site["id"],
            name=site["name"],
            status="rejected_security",
            reason=f"redline gate blocked Cardigann export: {', '.join(redline_hits)}",
            redacted_count=conv.redacted_count,
            warnings=sorted(set(warnings)),
            domains=list(conv.domains),
            conversions=conversions,
        )

    unique_warnings = sorted(set(warnings))
    return CardigannExportResult(
        source_file=source_file,
        site_id=site["id"],
        name=site["name"],
        status="ok_adapted" if unique_warnings else "ok",
        cardigann_doc=cardigann_doc,
        yaml_text=yaml_text,
        redacted_count=conv.redacted_count,
        warnings=unique_warnings,
        domains=list(conv.domains),
        conversions=conversions,
    )
