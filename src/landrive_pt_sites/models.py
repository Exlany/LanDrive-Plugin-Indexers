"""Canonical `SitePackCatalog` v1 and LanDrive Plugin Manifest v1 validation."""

from __future__ import annotations

import hashlib
import re
from typing import Any
from urllib.parse import unquote, urlsplit

from landrive_pt_sites.artifacts import ValidationError, canonical_entry_path
from landrive_pt_sites.security import (
    MAX_FILTER_ARG_BYTES,
    MAX_RULE_PATTERN_BYTES,
    SecurityRejectionError,
    contains_credential_literal,
    has_control_chars,
    is_credential_param_name,
    is_linear_safe_regex,
    normalize_public_domain,
)

PLUGIN_MANIFEST_VERSION = 1
SCHEMA_VERSION = 1
MIN_ENGINE_VERSION = "0.1.0"
MAX_DECLARATIVE_PACK_BYTES = 4 * 1024 * 1024
MAX_SITE_PACK_BYTES = 4 * 1024 * 1024
MAX_SEALED_PACK_BYTES = MAX_SITE_PACK_BYTES
MAX_CATALOG_SITES = 1024
SEALED_PACK_FORMAT_ID = "ldpk1-aes256gcm"
SEALED_PACK_SCHEMA = "sealed-indexer-pack@1"
DEFAULT_SEALED_KEY_ID = "k1"
SEALED_PACK_DEFAULT_MANIFEST_FILE = "pack/sealed-rules.v1.bin"
SEALED_PACK_MANIFEST_KEYS = frozenset({
    "file",
    "format",
    "key_id",
    "sha256",
    "byte_length",
    "plaintext_sha256",
    "site_count",
})
MAX_SITE_MIRROR_DOMAINS = 32
MAX_SITE_SEARCH_PATHS = 16
MAX_SITE_SEARCH_PARAMS = 32
MAX_SITE_CATEGORY_ENTRIES = 128
MAX_SITE_FIELDS = 48
MAX_FIELD_FILTERS = 16
MAX_FIELD_SELECTORS = 8
MAX_CASE_MAP_ENTRIES = 32
MAX_TEMPLATE_NODES = 64
MAX_TEMPLATE_DEPTH = 8
MAX_SITE_RESULT_NUM = 500

ALLOWED_PROTOCOLS = frozenset({
    "declarative_html",
    "torznab",
    "rss_feed",
    "rest_token_v1",
    "rest_api_key_v1",
    "csrf_session_v1",
    "peer_go_v1",
    "open_json_v1",
})

ALLOWED_MEDIA_TYPES = frozenset({"all", "movie", "tv", "music"})

SITE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
FIELD_NAME_RE = re.compile(r"^[a-z_][a-z0-9_]{0,47}$")
LANG_RE = re.compile(r"^[A-Za-z][A-Za-z_-]{1,15}$")
BOUNDED_TOKEN_RE = re.compile(r"^[A-Za-z0-9._+:-]+$")
LOWER_HEX_64_RE = re.compile(r"^[0-9a-f]{64}$")
SEALED_KEY_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,31}$")
SEALED_PACK_FILE_RE = re.compile(r"^pack/[a-z0-9][a-z0-9._-]{0,63}\.bin$")

SITE_DEF_KEYS = frozenset({
    "id",
    "name",
    "domain",
    "ext_domains",
    "public",
    "language",
    "encoding",
    "media_type",
    "protocol",
    "result_num",
    "login_path",
    "search",
    "browse",
    "category",
    "torrents",
    "rss",
    "rate_limit",
    "promotion_rules",
})


def compute_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def validate_template_ast(
    node: Any,
    *,
    depth: int = 0,
    counter: list[int] | None = None,
) -> None:
    if counter is None:
        counter = [0]
    if depth > MAX_TEMPLATE_DEPTH:
        raise ValidationError("template nesting exceeds maximum depth")
    counter[0] += 1
    if counter[0] > MAX_TEMPLATE_NODES:
        raise ValidationError("template exceeds maximum node count")
    if not isinstance(node, dict):
        raise ValidationError("template AST node must be a mapping")
    kind = node.get("kind")
    if kind == "literal":
        if set(node.keys()) != {"kind", "value"} or not isinstance(node.get("value"), str):
            raise ValidationError("invalid template literal node")
        value = node["value"]
        if len(value.encode("utf-8")) > 256 or has_control_chars(value):
            raise ValidationError("template literal is oversized or has control characters")
        if contains_credential_literal(value):
            raise ValidationError("credential literal detected in template literal")
    elif kind == "field_ref":
        if set(node.keys()) != {"kind", "field"} or not isinstance(node.get("field"), str):
            raise ValidationError("invalid template field_ref node")
        if not FIELD_NAME_RE.match(node["field"]):
            raise ValidationError(f"invalid template field_ref '{node['field']}'")
    elif kind == "concat":
        if set(node.keys()) != {"kind", "parts"} or not isinstance(node.get("parts"), list):
            raise ValidationError("invalid template concat node")
        for part in node["parts"]:
            validate_template_ast(part, depth=depth + 1, counter=counter)
    elif kind == "coalesce":
        if set(node.keys()) != {"kind", "choices"} or not isinstance(node.get("choices"), list):
            raise ValidationError("invalid template coalesce node")
        for choice in node["choices"]:
            validate_template_ast(choice, depth=depth + 1, counter=counter)
    elif kind == "if_non_empty":
        allowed = {"kind", "field", "then_branch", "else_branch"}
        if not set(node.keys()).issubset(allowed) or "field" not in node or "then_branch" not in node:
            raise ValidationError("invalid template if_non_empty node")
        if not isinstance(node["field"], str) or not FIELD_NAME_RE.match(node["field"]):
            raise ValidationError("invalid template conditional field name")
        validate_template_ast(node["then_branch"], depth=depth + 1, counter=counter)
        if node.get("else_branch") is not None:
            validate_template_ast(node["else_branch"], depth=depth + 1, counter=counter)
    elif kind == "filter":
        if set(node.keys()) != {"kind", "expr", "filter"} or not isinstance(node.get("filter"), dict):
            raise ValidationError("invalid template filter node")
        flt = node["filter"]
        op = flt.get("op")
        if op in ("trim", "lower", "upper"):
            if set(flt.keys()) != {"op"}:
                raise ValidationError(f"invalid template filter '{op}'")
        elif op == "replace":
            if set(flt.keys()) != {"op", "from", "to"}:
                raise ValidationError("invalid template replace filter")
            src, dst = flt.get("from"), flt.get("to")
            if (
                not isinstance(src, str)
                or not isinstance(dst, str)
                or len(src.encode("utf-8")) > 64
                or len(dst.encode("utf-8")) > 64
                or has_control_chars(src)
                or has_control_chars(dst)
                or contains_credential_literal(src)
                or contains_credential_literal(dst)
            ):
                raise ValidationError("invalid template replace filter arguments")
        else:
            raise ValidationError(f"unsupported template filter op '{op}'")
        validate_template_ast(node["expr"], depth=depth + 1, counter=counter)
    else:
        raise ValidationError(f"unsupported template AST kind '{kind}'")


def _validate_filter_op(site_id: str, field_name: str, flt: Any) -> None:
    if not isinstance(flt, dict):
        raise ValidationError(f"site '{site_id}' field '{field_name}': filter must be mapping")
    name = flt.get("name")
    if name == "re_search":
        if not set(flt.keys()).issubset({"name", "pattern", "group"}):
            raise ValidationError(f"site '{site_id}': unexpected keys in re_search")
        pat = flt.get("pattern")
        grp = flt.get("group", 0)
        if not isinstance(pat, str) or not isinstance(grp, int) or isinstance(grp, bool) or grp < 0:
            raise ValidationError(f"site '{site_id}': invalid re_search args")
        ok, err = is_linear_safe_regex(pat, group=grp)
        if not ok:
            raise ValidationError(f"site '{site_id}' field '{field_name}': {err}")
    elif name == "split":
        if not set(flt.keys()).issubset({"name", "separator", "index"}):
            raise ValidationError(f"site '{site_id}': unexpected keys in split")
        sep = flt.get("separator")
        idx = flt.get("index", 0)
        if (
            not isinstance(sep, str)
            or not isinstance(idx, int)
            or isinstance(idx, bool)
            or len(sep.encode("utf-8")) > MAX_FILTER_ARG_BYTES
            or has_control_chars(sep)
            or contains_credential_literal(sep)
        ):
            raise ValidationError(f"site '{site_id}': invalid split args")
    elif name == "replace":
        if set(flt.keys()) != {"name", "from", "to"}:
            raise ValidationError(f"site '{site_id}': invalid replace keys")
        for k in ("from", "to"):
            v = flt.get(k)
            if (
                not isinstance(v, str)
                or len(v.encode("utf-8")) > MAX_FILTER_ARG_BYTES
                or has_control_chars(v)
                or contains_credential_literal(v)
            ):
                raise ValidationError(f"site '{site_id}': invalid replace.{k}")
    elif name == "append_left":
        if set(flt.keys()) != {"name", "prefix"}:
            raise ValidationError(f"site '{site_id}': invalid append_left keys")
        v = flt.get("prefix")
        if (
            not isinstance(v, str)
            or len(v.encode("utf-8")) > MAX_FILTER_ARG_BYTES
            or has_control_chars(v)
            or contains_credential_literal(v)
        ):
            raise ValidationError(f"site '{site_id}': invalid append_left.prefix")
    elif name == "append_right":
        if set(flt.keys()) != {"name", "suffix"}:
            raise ValidationError(f"site '{site_id}': invalid append_right keys")
        v = flt.get("suffix")
        if (
            not isinstance(v, str)
            or len(v.encode("utf-8")) > MAX_FILTER_ARG_BYTES
            or has_control_chars(v)
            or contains_credential_literal(v)
        ):
            raise ValidationError(f"site '{site_id}': invalid append_right.suffix")
    elif name == "query_string":
        if set(flt.keys()) != {"name", "key"}:
            raise ValidationError(f"site '{site_id}': invalid query_string keys")
        k = flt.get("key")
        if (
            not isinstance(k, str)
            or not k
            or len(k.encode("utf-8")) > MAX_FILTER_ARG_BYTES
            or has_control_chars(k)
            or is_credential_param_name(k)
            or contains_credential_literal(k)
        ):
            raise ValidationError(f"site '{site_id}': invalid query_string.key")
    elif name in ("strip", "date_parse", "lowercase", "uppercase"):
        if set(flt.keys()) != {"name"}:
            raise ValidationError(f"site '{site_id}': unexpected keys in {name}")
    else:
        raise ValidationError(f"site '{site_id}': unsupported filter '{name}'")


def _validate_fields(site_id: str, fields: Any) -> None:
    if not isinstance(fields, dict):
        raise ValidationError(f"site '{site_id}': fields must be mapping")
    if len(fields) > MAX_SITE_FIELDS:
        raise ValidationError(f"site '{site_id}': fields exceed {MAX_SITE_FIELDS}")
    allowed_keys = {
        "selector",
        "selectors",
        "attribute",
        "remove",
        "index",
        "contents",
        "case_map",
        "template",
        "filters",
    }
    for fname, spec in fields.items():
        if not isinstance(fname, str) or not FIELD_NAME_RE.fullmatch(fname):
            raise ValidationError(f"site '{site_id}': invalid field name '{fname}'")
        if not isinstance(spec, dict) or not set(spec.keys()).issubset(allowed_keys):
            raise ValidationError(f"site '{site_id}' field '{fname}': unknown or invalid spec keys")
        sel = spec.get("selector")
        if sel is not None and (
            not isinstance(sel, str)
            or len(sel.encode("utf-8")) > MAX_RULE_PATTERN_BYTES
            or has_control_chars(sel)
        ):
            raise ValidationError(f"site '{site_id}' field '{fname}': invalid selector")
        sels = spec.get("selectors", [])
        if not isinstance(sels, list) or len(sels) > MAX_FIELD_SELECTORS:
            raise ValidationError(f"site '{site_id}' field '{fname}': invalid selectors list")
        for s in sels:
            if not isinstance(s, str) or len(s.encode("utf-8")) > MAX_RULE_PATTERN_BYTES or has_control_chars(s):
                raise ValidationError(f"site '{site_id}' field '{fname}': invalid selectors item")
        attr = spec.get("attribute")
        if attr is not None and (
            not isinstance(attr, str) or not attr or len(attr.encode("utf-8")) > 64 or has_control_chars(attr)
        ):
            raise ValidationError(f"site '{site_id}' field '{fname}': invalid attribute")
        rem = spec.get("remove")
        if rem is not None and (
            not isinstance(rem, str) or len(rem.encode("utf-8")) > MAX_RULE_PATTERN_BYTES or has_control_chars(rem)
        ):
            raise ValidationError(f"site '{site_id}' field '{fname}': invalid remove")
        for int_key in ("index", "contents"):
            val = spec.get(int_key)
            if val is not None and (not isinstance(val, int) or isinstance(val, bool) or val < 0):
                raise ValidationError(f"site '{site_id}' field '{fname}': invalid {int_key}")
        case_map = spec.get("case_map", {})
        if not isinstance(case_map, dict) or len(case_map) > MAX_CASE_MAP_ENTRIES:
            raise ValidationError(f"site '{site_id}' field '{fname}': invalid case_map")
        for ck, cv in case_map.items():
            if (
                not isinstance(ck, str)
                or not isinstance(cv, str)
                or len(ck.encode("utf-8")) > MAX_RULE_PATTERN_BYTES
                or len(cv.encode("utf-8")) > 64
                or has_control_chars(ck)
                or has_control_chars(cv)
                or contains_credential_literal(ck)
                or contains_credential_literal(cv)
            ):
                raise ValidationError(f"site '{site_id}' field '{fname}': invalid case_map entry")
        if spec.get("template") is not None:
            validate_template_ast(spec["template"])
        flts = spec.get("filters", [])
        if not isinstance(flts, list) or len(flts) > MAX_FIELD_FILTERS:
            raise ValidationError(f"site '{site_id}' field '{fname}': too many filters")
        for flt in flts:
            _validate_filter_op(site_id, fname, flt)


def _validate_rel_path(site_id: str, path: Any) -> None:
    if (
        not isinstance(path, str)
        or not path
        or len(path.encode("utf-8")) > 512
        or "://" in path
        or path.startswith("//")
        or "\\" in path
        or has_control_chars(path)
        or contains_credential_literal(path)
    ):
        raise ValidationError(f"site '{site_id}': unsafe or invalid relative rule path '{path}'")
    try:
        parsed_path = urlsplit(path).path
    except ValueError as exc:
        raise ValidationError(f"site '{site_id}': malformed relative rule path '{path}'") from exc
    decoded = parsed_path
    for _ in range(2):
        if (
            "\\" in decoded
            or "://" in decoded
            or decoded.startswith("//")
            or has_control_chars(decoded)
            or any(seg in (".", "..") for seg in decoded.split("/"))
        ):
            raise ValidationError(f"site '{site_id}': unsafe or invalid relative rule path '{path}'")
        next_decoded = unquote(decoded)
        if next_decoded == decoded:
            break
        decoded = next_decoded
    if (
        "\\" in decoded
        or "://" in decoded
        or decoded.startswith("//")
        or has_control_chars(decoded)
        or any(seg in (".", "..") for seg in decoded.split("/"))
    ):
        raise ValidationError(f"site '{site_id}': unsafe or invalid relative rule path '{path}'")


def validate_site_definition(site: Any, *, allow_test_invalid: bool = False) -> None:
    """Validates a single canonical `SiteDefinition` conforming to SitePackCatalog v1."""
    if not isinstance(site, dict):
        raise ValidationError("site definition must be a mapping")
    unknown = set(site.keys()) - SITE_DEF_KEYS
    if unknown:
        raise ValidationError(f"unknown site definition fields: {sorted(unknown)}")

    sid = site.get("id")
    if not isinstance(sid, str) or not SITE_ID_RE.fullmatch(sid):
        raise ValidationError(f"invalid site id '{sid}'")
    name = site.get("name")
    if (
        not isinstance(name, str)
        or not name
        or len(name.encode("utf-8")) > 128
        or name.strip() != name
        or has_control_chars(name)
    ):
        raise ValidationError(f"site '{sid}': invalid name")

    try:
        primary = normalize_public_domain(site.get("domain"), allow_test_invalid=allow_test_invalid)
    except SecurityRejectionError as exc:
        raise ValidationError(f"site '{sid}': {exc}") from exc

    ext = site.get("ext_domains", [])
    if not isinstance(ext, list) or len(ext) > MAX_SITE_MIRROR_DOMAINS:
        raise ValidationError(f"site '{sid}': invalid ext_domains")
    seen_domains = {primary}
    for m in ext:
        try:
            norm = normalize_public_domain(m, allow_test_invalid=allow_test_invalid)
        except SecurityRejectionError as exc:
            raise ValidationError(f"site '{sid}': mirror {exc}") from exc
        if norm in seen_domains:
            raise ValidationError(f"site '{sid}': duplicate mirror domain '{m}'")
        seen_domains.add(norm)

    if not isinstance(site.get("public", False), bool):
        raise ValidationError(f"site '{sid}': public must be boolean")
    lang = site.get("language", "zh")
    if not isinstance(lang, str) or not LANG_RE.match(lang):
        raise ValidationError(f"site '{sid}': invalid language '{lang}'")
    enc = site.get("encoding")
    if enc is not None and (
        not isinstance(enc, str) or not (2 <= len(enc) <= 32) or not BOUNDED_TOKEN_RE.match(enc)
    ):
        raise ValidationError(f"site '{sid}': invalid encoding '{enc}'")
    media_type = site.get("media_type", "all")
    if not isinstance(media_type, str) or media_type not in ALLOWED_MEDIA_TYPES:
        raise ValidationError(f"site '{sid}': invalid media_type")
    protocol = site.get("protocol", "declarative_html")
    if not isinstance(protocol, str) or protocol not in ALLOWED_PROTOCOLS:
        raise ValidationError(f"site '{sid}': invalid protocol '{protocol}'")
    result_num = site.get("result_num", 100)
    if not isinstance(result_num, int) or isinstance(result_num, bool) or not (1 <= result_num <= MAX_SITE_RESULT_NUM):
        raise ValidationError(f"site '{sid}': result_num out of range")
    if site.get("login_path") is not None:
        _validate_rel_path(sid, site["login_path"])

    # Search
    search = site.get("search", {})
    if not isinstance(search, dict) or not set(search.keys()).issubset(
        {"paths", "params", "batch", "imdbid_format", "result_media_type"}
    ):
        raise ValidationError(f"site '{sid}': invalid search object")
    paths = search.get("paths", [])
    if not isinstance(paths, list) or len(paths) > MAX_SITE_SEARCH_PATHS:
        raise ValidationError(f"site '{sid}': invalid search.paths")
    for p in paths:
        if not isinstance(p, dict) or not set(p.keys()).issubset({"path", "media_type", "method"}):
            raise ValidationError(f"site '{sid}': invalid search path entry")
        _validate_rel_path(sid, p.get("path"))
        path_type = p.get("media_type", "all")
        if not isinstance(path_type, str) or path_type not in ALLOWED_MEDIA_TYPES:
            raise ValidationError(f"site '{sid}': invalid search path media_type")
        if p.get("method") is not None and p.get("method") not in ("get", "post"):
            raise ValidationError(f"site '{sid}': invalid search path method")
    params = search.get("params", {})
    if not isinstance(params, dict) or len(params) > MAX_SITE_SEARCH_PARAMS:
        raise ValidationError(f"site '{sid}': invalid search.params")
    for pk, pv in params.items():
        if (
            not isinstance(pk, str)
            or not isinstance(pv, str)
            or not pk
            or len(pk.encode("utf-8")) > 64
            or len(pv.encode("utf-8")) > 256
            or has_control_chars(pk)
            or has_control_chars(pv)
            or is_credential_param_name(pk)
            or contains_credential_literal(pv)
        ):
            raise ValidationError(f"site '{sid}': invalid search param '{pk}'")

    batch = search.get("batch")
    if batch is not None:
        if not isinstance(batch, dict) or not set(batch.keys()).issubset({"delimiter", "space_replace"}) or "delimiter" not in batch:
            raise ValidationError(f"site '{sid}': invalid search.batch object")
        delim = batch.get("delimiter")
        space_rep = batch.get("space_replace", "")
        if (
            not isinstance(delim, str)
            or not delim
            or len(delim.encode("utf-8")) > 16
            or has_control_chars(delim)
            or contains_credential_literal(delim)
            or not isinstance(space_rep, str)
            or len(space_rep.encode("utf-8")) > 16
            or has_control_chars(space_rep)
            or contains_credential_literal(space_rep)
        ):
            raise ValidationError(f"site '{sid}': invalid search.batch values")

    imdbid_format = search.get("imdbid_format")
    if imdbid_format is not None:
        if (
            not isinstance(imdbid_format, str)
            or not imdbid_format
            or len(imdbid_format.encode("utf-8")) > 64
            or has_control_chars(imdbid_format)
            or contains_credential_literal(imdbid_format)
        ):
            raise ValidationError(f"site '{sid}': invalid search.imdbid_format")

    rmt = search.get("result_media_type")
    if rmt is not None:
        if (
            not isinstance(rmt, str)
            or not rmt
            or len(rmt.encode("utf-8")) > 64
            or has_control_chars(rmt)
            or contains_credential_literal(rmt)
        ):
            raise ValidationError(f"site '{sid}': invalid search.result_media_type")

    # Browse
    browse = site.get("browse")
    if browse is not None:
        if not isinstance(browse, dict) or not set(browse.keys()).issubset({"path", "start"}):
            raise ValidationError(f"site '{sid}': invalid browse spec")
        _validate_rel_path(sid, browse.get("path"))
        start = browse.get("start", 0)
        if not isinstance(start, int) or isinstance(start, bool) or not (0 <= start <= 10):
            raise ValidationError(f"site '{sid}': browse.start out of range")

    # Category
    cat = site.get("category", {})
    if not isinstance(cat, dict) or not set(cat.keys()).issubset(
        {"field", "delimiter", "param", "movie", "tv", "music"}
    ):
        raise ValidationError(f"site '{sid}': invalid category object")
    cat_field = cat.get("field")
    if cat_field is not None:
        if (
            not isinstance(cat_field, str)
            or not cat_field
            or len(cat_field.encode("utf-8")) > 64
            or has_control_chars(cat_field)
            or is_credential_param_name(cat_field)
            or contains_credential_literal(cat_field)
        ):
            raise ValidationError(f"site '{sid}': invalid category.field")
    cat_param = cat.get("param")
    if cat_param is not None:
        if (
            not isinstance(cat_param, str)
            or not cat_param
            or len(cat_param.encode("utf-8")) > 64
            or has_control_chars(cat_param)
            or is_credential_param_name(cat_param)
            or contains_credential_literal(cat_param)
        ):
            raise ValidationError(f"site '{sid}': invalid category.param")
    cat_delim = cat.get("delimiter")
    if cat_delim is not None:
        if (
            not isinstance(cat_delim, str)
            or len(cat_delim.encode("utf-8")) > 32
            or has_control_chars(cat_delim)
            or contains_credential_literal(cat_delim)
        ):
            raise ValidationError(f"site '{sid}': invalid category.delimiter")
    for group_name in ("movie", "tv", "music"):
        grp = cat.get(group_name, [])
        if not isinstance(grp, list) or len(grp) > MAX_SITE_CATEGORY_ENTRIES:
            raise ValidationError(f"site '{sid}': category.{group_name} exceeds limit")
        seen_cids: set[str] = set()
        for entry in grp:
            if not isinstance(entry, dict) or not set(entry.keys()).issubset(
                {"id", "cat", "desc", "param", "value"}
            ):
                raise ValidationError(f"site '{sid}': invalid category entry")
            cid = entry.get("id")
            clabel = entry.get("cat", "")
            cdesc = entry.get("desc")
            cparam = entry.get("param")
            cvalue = entry.get("value")
            if (
                not isinstance(cid, str)
                or not cid
                or len(cid.encode("utf-8")) > 64
                or has_control_chars(cid)
                or cid in seen_cids
                or not isinstance(clabel, str)
                or len(clabel.encode("utf-8")) > 128
                or has_control_chars(clabel)
                or contains_credential_literal(cid)
                or contains_credential_literal(clabel)
            ):
                raise ValidationError(f"site '{sid}': invalid or duplicate category id '{cid}'")
            if cdesc is not None and (
                not isinstance(cdesc, str)
                or len(cdesc.encode("utf-8")) > 256
                or has_control_chars(cdesc)
                or contains_credential_literal(cdesc)
            ):
                raise ValidationError(f"site '{sid}': invalid category entry desc for '{cid}'")
            if cparam is not None and (
                not isinstance(cparam, str)
                or not cparam
                or len(cparam.encode("utf-8")) > 64
                or has_control_chars(cparam)
                or is_credential_param_name(cparam)
                or contains_credential_literal(cparam)
            ):
                raise ValidationError(f"site '{sid}': invalid or credential category entry param '{cparam}'")
            if cvalue is not None and (
                not isinstance(cvalue, str)
                or len(cvalue.encode("utf-8")) > 128
                or has_control_chars(cvalue)
                or contains_credential_literal(cvalue)
            ):
                raise ValidationError(f"site '{sid}': invalid category entry value for '{cid}'")
            seen_cids.add(cid)

    # Torrents
    torrents = site.get("torrents", {})
    if not isinstance(torrents, dict) or not set(torrents.keys()).issubset({"list_selector", "fields"}):
        raise ValidationError(f"site '{sid}': invalid torrents object")
    lsel = torrents.get("list_selector", "")
    if not isinstance(lsel, str) or len(lsel.encode("utf-8")) > MAX_RULE_PATTERN_BYTES or has_control_chars(lsel):
        raise ValidationError(f"site '{sid}': invalid torrents.list_selector")
    if protocol == "declarative_html" and not lsel.strip():
        raise ValidationError(f"site '{sid}': declarative_html requires torrents.list_selector")
    _validate_fields(sid, torrents.get("fields", {}))

    # RSS
    rss = site.get("rss")
    if rss is not None:
        if not isinstance(rss, dict) or not set(rss.keys()).issubset(
            {"feed_path", "preserve_params", "credential_params", "expired_markers", "fields"}
        ):
            raise ValidationError(f"site '{sid}': invalid rss spec")
        if rss.get("feed_path") is not None:
            _validate_rel_path(sid, rss["feed_path"])
        for list_key, max_items in (
            ("preserve_params", 32),
            ("credential_params", 16),
            ("expired_markers", 32),
        ):
            items = rss.get(list_key, [])
            if not isinstance(items, list) or len(items) > max_items:
                raise ValidationError(f"site '{sid}': rss.{list_key} exceeds limit")
            for item in items:
                if (
                    not isinstance(item, str)
                    or not item
                    or len(item.encode("utf-8")) > 128
                    or has_control_chars(item)
                    or contains_credential_literal(item)
                ):
                    raise ValidationError(f"site '{sid}': invalid rss.{list_key} item")
        _validate_fields(sid, rss.get("fields", {}))

    # Rate limit (optional via #[serde(default)] on SiteDefinition)
    rl = site.get("rate_limit")
    if rl is not None:
        if not isinstance(rl, dict) or set(rl.keys()) != {
            "interval_secs",
            "max_requests",
            "min_delay_secs",
            "timeout_secs",
        }:
            raise ValidationError(f"site '{sid}': invalid rate_limit")
        for rl_key in ("interval_secs", "max_requests", "min_delay_secs", "timeout_secs"):
            val = rl[rl_key]
            if not isinstance(val, int) or isinstance(val, bool):
                raise ValidationError(f"site '{sid}': rate_limit.{rl_key} must be integer")
        if (
            not (0 <= rl["interval_secs"] <= 86_400)
            or not (0 <= rl["min_delay_secs"] <= 3_600)
            or not (1 <= rl["timeout_secs"] <= 120)
            or not (0 <= rl["max_requests"] <= 600)
            or (rl["interval_secs"] > 0 and rl["max_requests"] == 0)
        ):
            raise ValidationError(f"site '{sid}': rate_limit out of bounds")

    # Promotion rules
    pr = site.get("promotion_rules", {})
    if not isinstance(pr, dict) or not set(pr.keys()).issubset(
        {
            "default_download_percent",
            "default_upload_percent",
            "free_tags",
            "half_tags",
            "double_upload_tags",
            "hr_tags",
        }
    ):
        raise ValidationError(f"site '{sid}': invalid promotion_rules")
    dl_pct = pr.get("default_download_percent", 100)
    ul_pct = pr.get("default_upload_percent", 100)
    if (
        not isinstance(dl_pct, int)
        or isinstance(dl_pct, bool)
        or not isinstance(ul_pct, int)
        or isinstance(ul_pct, bool)
        or not (0 <= dl_pct <= 100)
        or not (0 <= ul_pct <= 1000)
    ):
        raise ValidationError(f"site '{sid}': promotion percentages out of bounds")
    for tag_key in ("free_tags", "half_tags", "double_upload_tags", "hr_tags"):
        tags = pr.get(tag_key, [])
        if not isinstance(tags, list) or len(tags) > 32:
            raise ValidationError(f"site '{sid}': promotion_rules.{tag_key} invalid or exceeds limit")
        for tag in tags:
            if (
                not isinstance(tag, str)
                or not tag
                or len(tag.encode("utf-8")) > 64
                or has_control_chars(tag)
                or contains_credential_literal(tag)
            ):
                raise ValidationError(f"site '{sid}': invalid promotion_rules.{tag_key} entry")


def validate_catalog(
    catalog: Any,
    *,
    allow_test_invalid: bool = False,
    enforce_site_limit: bool = True,
) -> None:
    """Validates a complete `SitePackCatalog` v1 document."""
    if not isinstance(catalog, dict) or set(catalog.keys()) != {"schema_version", "sites"}:
        raise ValidationError("catalog must have exact keys {'schema_version', 'sites'}")
    if type(catalog["schema_version"]) is not int or catalog["schema_version"] != SCHEMA_VERSION:
        raise ValidationError(f"unsupported schema_version: {catalog['schema_version']}")
    sites = catalog["sites"]
    if not isinstance(sites, list):
        raise ValidationError("catalog.sites must be a list")
    if enforce_site_limit and len(sites) > MAX_CATALOG_SITES:
        raise ValidationError(f"catalog has {len(sites)} sites, exceeding MAX_CATALOG_SITES={MAX_CATALOG_SITES}")
    prev_id: str | None = None
    seen: set[str] = set()
    for site in sites:
        validate_site_definition(site, allow_test_invalid=allow_test_invalid)
        sid = site["id"]
        if sid in seen:
            raise ValidationError(f"duplicate site id '{sid}'")
        if prev_id is not None and prev_id >= sid:
            raise ValidationError(f"catalog is not strictly sorted by id near '{sid}'")
        seen.add(sid)
        prev_id = sid


def validate_sealed_pack_metadata(
    sealed_pack: Any,
    *,
    public_site_count: int = 0,
    enforce_site_limit: bool = True,
) -> None:
    """Validates the optional `sealed_pack` metadata entry in `site-pack.manifest.json`."""
    if not isinstance(sealed_pack, dict) or set(sealed_pack.keys()) != SEALED_PACK_MANIFEST_KEYS:
        raise ValidationError("sealed_pack metadata keys mismatch")

    sealed_file = sealed_pack.get("file")
    if (
        not isinstance(sealed_file, str)
        or has_control_chars(sealed_file)
        or ".." in sealed_file
        or "\\" in sealed_file
        or not SEALED_PACK_FILE_RE.fullmatch(sealed_file)
    ):
        raise ValidationError(f"invalid sealed_pack.file: {sealed_file!r}")

    if sealed_pack.get("format") != SEALED_PACK_FORMAT_ID:
        raise ValidationError(
            f"unsupported sealed_pack.format: {sealed_pack.get('format')!r} (expected {SEALED_PACK_FORMAT_ID!r})"
        )

    key_id = sealed_pack.get("key_id")
    if not isinstance(key_id, str) or not SEALED_KEY_ID_RE.fullmatch(key_id):
        raise ValidationError(f"invalid sealed_pack.key_id: {key_id!r}")

    for digest_key in ("sha256", "plaintext_sha256"):
        digest_val = sealed_pack.get(digest_key)
        if not isinstance(digest_val, str) or not LOWER_HEX_64_RE.fullmatch(digest_val):
            raise ValidationError(f"invalid sealed_pack.{digest_key}")

    # A JSON envelope requires nonempty ciphertext between the nonce and tag.
    min_container_bytes = 6 + 2 + 1 + len(key_id) + 12 + 1 + 16
    byte_length = sealed_pack.get("byte_length")
    if (
        not isinstance(byte_length, int)
        or isinstance(byte_length, bool)
        or not (min_container_bytes <= byte_length <= MAX_SEALED_PACK_BYTES)
    ):
        raise ValidationError(
            f"invalid sealed_pack.byte_length: {byte_length!r} "
            f"(expected {min_container_bytes}..={MAX_SEALED_PACK_BYTES})"
        )

    site_count = sealed_pack.get("site_count")
    if not isinstance(site_count, int) or isinstance(site_count, bool) or site_count < 0:
        raise ValidationError(f"invalid sealed_pack.site_count: {site_count!r}")
    if enforce_site_limit:
        if site_count > MAX_CATALOG_SITES:
            raise ValidationError(
                f"sealed_pack.site_count ({site_count}) exceeds MAX_CATALOG_SITES={MAX_CATALOG_SITES}"
            )
        if public_site_count + site_count > MAX_CATALOG_SITES:
            raise ValidationError(
                f"combined public ({public_site_count}) + sealed ({site_count}) sites exceed "
                f"MAX_CATALOG_SITES={MAX_CATALOG_SITES}"
            )


def validate_manifest(
    manifest: Any,
    catalog_bytes: bytes,
    catalog: Any,
    *,
    allow_test_invalid: bool = False,
    enforce_site_limit: bool = True,
) -> None:
    """Validates a `SitePackManifest` against `catalog_bytes` and `catalog`."""
    required_keys = {
        "schema_version",
        "pack_revision",
        "site_count",
        "catalog_sha256",
        "min_engine_version",
    }
    optional_keys = {"sealed_pack"}
    if (
        not isinstance(manifest, dict)
        or not required_keys.issubset(manifest.keys())
        or not set(manifest.keys()).issubset(required_keys | optional_keys)
    ):
        raise ValidationError("manifest keys mismatch")
    if type(manifest["schema_version"]) is not int or manifest["schema_version"] != SCHEMA_VERSION:
        raise ValidationError("unsupported manifest schema_version")
    if len(catalog_bytes) > MAX_SITE_PACK_BYTES:
        raise ValidationError(f"catalog_bytes ({len(catalog_bytes)}) exceeds {MAX_SITE_PACK_BYTES}")
    for field, limit in (("pack_revision", 64), ("min_engine_version", 32)):
        token = manifest[field]
        if not isinstance(token, str) or len(token) > limit or not BOUNDED_TOKEN_RE.fullmatch(token):
            raise ValidationError(f"invalid manifest.{field}")
    if not isinstance(manifest["catalog_sha256"], str) or not LOWER_HEX_64_RE.fullmatch(manifest["catalog_sha256"]):
        raise ValidationError("invalid manifest.catalog_sha256")
    actual_sha = compute_sha256(catalog_bytes)
    if actual_sha != manifest["catalog_sha256"]:
        raise ValidationError(f"digest mismatch: expected {manifest['catalog_sha256']}, actual {actual_sha}")
    validate_catalog(catalog, allow_test_invalid=allow_test_invalid, enforce_site_limit=enforce_site_limit)
    if type(manifest["site_count"]) is not int or manifest["site_count"] != len(catalog["sites"]):
        raise ValidationError(f"site_count mismatch: {manifest['site_count']} != {len(catalog['sites'])}")
    if "sealed_pack" in manifest:
        validate_sealed_pack_metadata(
            manifest["sealed_pack"],
            public_site_count=len(catalog["sites"]),
            enforce_site_limit=enforce_site_limit,
        )


def validate_plugin_manifest(
    plugin_manifest: Any,
    *,
    allow_test_invalid: bool = False,
) -> None:
    """Validates a `landrive.plugin.json` document against LanDrive Plugin Manifest v1."""
    if not isinstance(plugin_manifest, dict):
        raise ValidationError("plugin manifest must be a JSON object")
    mv = plugin_manifest.get("manifest_version")
    if type(mv) is not int or mv != PLUGIN_MANIFEST_VERSION:
        raise ValidationError(
            f"unsupported plugin manifest_version: {mv!r} (expected {PLUGIN_MANIFEST_VERSION})"
        )
    host_api_major = plugin_manifest.get("host_api_major")
    if type(host_api_major) is not int or host_api_major != 1:
        raise ValidationError(f"unsupported host_api_major: {host_api_major!r}")
    for required_str in ("plugin_id", "publisher_id", "version", "config_schema"):
        val = plugin_manifest.get(required_str)
        if not isinstance(val, str) or not val.strip() or has_control_chars(val):
            raise ValidationError(f"invalid plugin manifest.{required_str}")

    runtime = plugin_manifest.get("runtime")
    if not isinstance(runtime, dict):
        raise ValidationError("plugin manifest.runtime must be an object")
    rt_kind = runtime.get("kind")
    resources = plugin_manifest.get("resources")
    if not isinstance(resources, dict):
        raise ValidationError("plugin manifest.resources must be an object")

    if rt_kind == "declarative-pack":
        for rt_key in ("engine", "pack_kind", "entry"):
            rt_val = runtime.get(rt_key)
            if not isinstance(rt_val, str) or not rt_val.strip() or has_control_chars(rt_val):
                raise ValidationError(f"invalid plugin manifest.runtime.{rt_key}")
        max_pack_bytes = resources.get("max_pack_bytes")
        if (
            not isinstance(max_pack_bytes, int)
            or isinstance(max_pack_bytes, bool)
            or not (1 <= max_pack_bytes <= MAX_DECLARATIVE_PACK_BYTES)
        ):
            raise ValidationError(
                f"plugin manifest.resources.max_pack_bytes must be within 1..={MAX_DECLARATIVE_PACK_BYTES}"
            )
    elif rt_kind == "managed-native-process":
        if runtime.get("protocol") != "stdio-framed-jsonrpc-v1":
            raise ValidationError(
                "managed-native-process runtime.protocol must be 'stdio-framed-jsonrpc-v1'"
            )
        targets = runtime.get("targets")
        if not isinstance(targets, list) or not (1 <= len(targets) <= 8):
            raise ValidationError("managed-native-process runtime.targets must contain 1..=8 entries")
        seen_platforms: set[tuple[str, str]] = set()
        for target in targets:
            if not isinstance(target, dict):
                raise ValidationError("runtime.targets entry must be an object")
            target_os = target.get("os")
            target_arch = target.get("arch")
            if target_os not in ("linux", "windows", "macos"):
                raise ValidationError(f"invalid target os: {target_os!r}")
            if target_arch not in ("x86_64", "aarch64"):
                raise ValidationError(f"invalid target arch: {target_arch!r}")
            platform_key = (target_os, target_arch)
            if platform_key in seen_platforms:
                raise ValidationError(
                    f"duplicate runtime.targets platform: {target_os}/{target_arch}"
                )
            seen_platforms.add(platform_key)
            if target.get("entry") != canonical_entry_path(target_os, target_arch):
                raise ValidationError("noncanonical native target entry path")
            sha = target.get("sha256")
            if not isinstance(sha, str) or not LOWER_HEX_64_RE.fullmatch(sha) or len(set(sha)) <= 1:
                raise ValidationError(f"invalid target sha256: {sha!r}")
            byte_len = target.get("byte_length")
            if not isinstance(byte_len, int) or isinstance(byte_len, bool) or not (1024 <= byte_len <= 33_554_432):
                raise ValidationError(f"invalid target byte_length: {byte_len!r}")
        for key, lo, hi in (
            ("memory_bytes", 1_048_576, 268_435_456),
            ("deadline_ms", 1_000, 30_000),
            ("max_input_bytes", 1, 262_144),
            ("max_output_bytes", 1, 1_048_576),
            ("max_concurrency", 1, 4),
            ("min_interval_ms", 0, 60_000),
        ):
            val = resources.get(key)
            if not isinstance(val, int) or isinstance(val, bool) or not (lo <= val <= hi):
                raise ValidationError(f"plugin manifest.resources.{key} out of bounds [{lo}, {hi}]")
        sealed = plugin_manifest.get("sealed_state")
        if sealed is not None:
            if not isinstance(sealed, dict):
                raise ValidationError("plugin manifest.sealed_state must be an object")
            mk = sealed.get("max_keys")
            mvb = sealed.get("max_value_bytes")
            mtb = sealed.get("max_total_bytes")
            if (
                not isinstance(mk, int)
                or isinstance(mk, bool)
                or not isinstance(mvb, int)
                or isinstance(mvb, bool)
                or not isinstance(mtb, int)
                or isinstance(mtb, bool)
                or not (1 <= mk <= 16 and 1 <= mvb <= 16_384 and 1 <= mtb <= 65_536 and mvb <= mtb)
            ):
                raise ValidationError("plugin manifest.sealed_state limits out of bounds")
    else:
        raise ValidationError(
            "plugin manifest.runtime.kind must be 'declarative-pack' or 'managed-native-process'"
        )

    egress = plugin_manifest.get("egress_allowlist")
    if not isinstance(egress, list):
        raise ValidationError("plugin manifest.egress_allowlist must be a list")
    if rt_kind == "managed-native-process" and len(egress) > MAX_NATIVE_EGRESS_ALLOWLIST_ENTRIES:
        raise ValidationError(
            f"managed-native-process egress_allowlist exceeds limit {MAX_NATIVE_EGRESS_ALLOWLIST_ENTRIES}: got {len(egress)}"
        )
    seen_domains: set[str] = set()
    for entry in egress:
        if not isinstance(entry, dict):
            raise ValidationError("egress_allowlist entry must be an object")
        try:
            normalized = normalize_public_domain(
                entry.get("domain"), allow_test_invalid=allow_test_invalid
            )
        except SecurityRejectionError as exc:
            raise ValidationError(f"invalid egress_allowlist domain: {exc}") from exc
        if normalized in seen_domains:
            raise ValidationError(f"duplicate egress_allowlist domain: {normalized}")
        seen_domains.add(normalized)
        port = entry.get("port")
        if type(port) is not int or port != 443:
            raise ValidationError(f"egress_allowlist port must be 443, got {port!r}")
        if entry != {"domain": normalized, "port": 443, "purpose": "search_and_fetch"}:
            raise ValidationError("noncanonical egress_allowlist entry")


MAX_NATIVE_EGRESS_ALLOWLIST_ENTRIES = 8
SAFE_JS_INTEGER = 9_007_199_254_740_991


def validate_native_schema_subset(schema: Any, depth: int = 0) -> None:
    """Validates a JSON Schema strictly against LanDrive host's `validate_schema_subset` rules."""
    if depth > 8:
        raise ValidationError("schema nesting depth exceeds limit 8")
    if not isinstance(schema, dict):
        raise ValidationError("schema node must be a JSON object")
    kind = schema.get("type")
    if not isinstance(kind, str):
        raise ValidationError("schema node missing string 'type'")

    specific_by_kind: dict[str, set[str]] = {
        "object": {"properties", "required", "additionalProperties"},
        "string": {"minLength", "maxLength", "enum"},
        "integer": {"minimum", "maximum", "enum"},
        "number": {"minimum", "maximum", "enum"},
        "boolean": set(),
        "null": set(),
        "array": {"items", "minItems", "maxItems"},
    }
    if kind not in specific_by_kind:
        raise ValidationError(f"unsupported schema type: {kind!r}")
    allowed_keys = {"type", "title", "description"} | specific_by_kind[kind]
    extra_keys = sorted(set(schema.keys()) - allowed_keys)
    if extra_keys:
        raise ValidationError(f"disallowed schema keywords for type {kind!r}: {extra_keys}")

    if kind == "object":
        if schema.get("additionalProperties") is not False:
            raise ValidationError("object schema must set additionalProperties: false")
        properties = schema.get("properties")
        if not isinstance(properties, dict) or len(properties) > 32:
            raise ValidationError("object schema must declare 0..=32 properties")
        for prop_schema in properties.values():
            validate_native_schema_subset(prop_schema, depth + 1)
    elif kind == "array":
        max_items = schema.get("maxItems")
        if not isinstance(max_items, int) or isinstance(max_items, bool) or not (0 <= max_items <= 1024):
            raise ValidationError("array schema must declare integer maxItems <= 1024")
        validate_native_schema_subset(schema.get("items"), depth + 1)
    elif kind == "string":
        max_len = schema.get("maxLength")
        if not isinstance(max_len, int) or isinstance(max_len, bool) or not (0 <= max_len <= 1_048_576):
            raise ValidationError("string schema must declare integer maxLength <= 1048576")


def validate_native_config_contributions(contributions: Any, config_schema: Any) -> None:
    """Validates `settings-form` fields against `config.schema.json` matching LanDrive host `ui.rs`."""
    if not isinstance(contributions, list):
        raise ValidationError("contributions must be a list")
    properties = config_schema.get("properties") if isinstance(config_schema, dict) else None
    for contrib in contributions:
        if not isinstance(contrib, dict) or contrib.get("kind") != "settings-form":
            continue
        if not isinstance(properties, dict):
            raise ValidationError("config schema missing properties for settings-form")
        for field in contrib.get("fields", []):
            prop = properties.get(field.get("property"))
            if not isinstance(prop, dict):
                raise ValidationError(f"settings-form field references missing property {field.get('property')!r}")
            fkind = field.get("kind")
            pkind = prop.get("type")
            if fkind == "toggle":
                if pkind != "boolean":
                    raise ValidationError("toggle field must bind to boolean property")
            elif fkind == "text":
                if pkind != "string" or "enum" in prop:
                    raise ValidationError("text field must bind to non-enum string property")
            elif fkind == "integer":
                lo = prop.get("minimum")
                hi = prop.get("maximum")
                if (
                    pkind != "integer"
                    or "enum" in prop
                    or not isinstance(lo, int)
                    or isinstance(lo, bool)
                    or not isinstance(hi, int)
                    or isinstance(hi, bool)
                    or not (-SAFE_JS_INTEGER <= lo <= hi <= SAFE_JS_INTEGER)
                ):
                    raise ValidationError("integer field must bind to bounded integer property")
            elif fkind == "select":
                enum_vals = prop.get("enum")
                opt_vals = [opt.get("value") for opt in field.get("options", [])]
                if pkind != "string" or not isinstance(enum_vals, list) or set(enum_vals) != set(opt_vals):
                    raise ValidationError("select field options must match string enum exactly")
