"""Cardigann YAML (Jackett) parser and converter to LanDrive SitePackCatalog v1.

Strictly credential-free and fail-closed on SSRF/domain security boundaries.
Tracks every declarative rule engine compatibility gap transparently per site.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any
from urllib.parse import urlsplit

from landrive_pt_sites.models import (
    MAX_CASE_MAP_ENTRIES,
    MAX_FIELD_FILTERS,
    MAX_SITE_CATEGORY_ENTRIES,
    MAX_SITE_FIELDS,
    MAX_SITE_MIRROR_DOMAINS,
    MAX_SITE_SEARCH_PATHS,
    MAX_SITE_SEARCH_PARAMS,
    SITE_ID_RE,
    ValidationError,
    validate_site_definition,
)
from landrive_pt_sites.security import (
    MAX_FILTER_ARG_BYTES,
    MAX_RULE_PATTERN_BYTES,
    SENSITIVE_QUERY_KEYS,
    SecurityRejectionError,
    contains_credential_literal,
    has_control_chars,
    is_credential_param_name,
    is_linear_safe_regex,
    normalize_public_domain,
    normalize_rust_regex,
    sanitize_relative_path,
)
from landrive_pt_sites.templates import compile_go_template

# Regex matching Cardigann literal-only re_replace patterns (no regex metacharacters)
_REGEX_META_RE = re.compile(r"[.^$*+?{}\[\]\\|()]")
_GO_CRED_QUERY_RE = re.compile(
    r"(?i)[?&]?(?:passkey|rsskey|authkey|torrent_pass|apikey|api_key|token|cookie|cookies|password|secret|sign|sig|authorization)\s*=\s*\{\{[^}]*\}\}"
)
_GO_CONFIG_REF_RE = re.compile(r"\.Config\.([A-Za-z0-9_]+)")
_GO_ELSE_IF_RE = re.compile(r"^else\s+if\s+(.+)$")
_HTTP_URL_RE = re.compile(r"(?i)https?://[^\s\"'<>]+")
_CSS_UNSUPPORTED_PSEUDOS = (
    ":has(",
    ":nth-last-child(",
    ":nth-of-type(",
    ":nth-last-of-type(",
    ":last-of-type",
    ":first-of-type",
    ":root",
)
_NTH_ANB_RE = re.compile(r":nth-child\(([^)]+)\)")


@dataclass
class ConversionResult:
    source_file: str
    site_id: str
    name: str
    source_format: str  # "cardigann" | "compat-site-schema"
    framework: str
    access_type: str  # "private" | "semi-private" | "public"
    language: str
    protocol: str
    auth_mode: str
    status: str  # "ok_full" | "ok_adapted" | "rejected_security" | "failed"
    site: dict[str, Any] | None = None
    reason: str | None = None
    redacted_count: int = 0
    engine_gaps: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    source_upstream: str | None = None
    override_applied: bool = False

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "source_file": self.source_file,
            "site_id": self.site_id,
            "name": self.name,
            "source_format": self.source_format,
            "framework": self.framework,
            "access_type": self.access_type,
            "language": self.language,
            "protocol": self.protocol,
            "auth_mode": self.auth_mode,
            "status": self.status,
            "reason": self.reason,
            "redacted_count": self.redacted_count,
            "engine_gaps": sorted(set(self.engine_gaps)),
            "domains": self.domains,
        }
        if self.source_upstream is not None:
            out["source_upstream"] = self.source_upstream
        if self.override_applied:
            out["override_applied"] = True
        return out


def classify_cardigann_framework(doc: dict[str, Any]) -> str:
    desc = str(doc.get("description") or "").lower()
    search = doc.get("search") if isinstance(doc.get("search"), dict) else {}
    paths = search.get("paths") or []
    if not paths and search.get("path"):
        paths = [{"path": search["path"]}]
    path_strs = " ".join(str(p.get("path", "")).lower() for p in paths if isinstance(p, dict))
    resp_types = {
        str((p.get("response") or {}).get("type", "")).lower()
        for p in paths
        if isinstance(p, dict) and isinstance(p.get("response"), dict)
    }
    row_sel = str((search.get("rows") or {}).get("selector", "")).lower()
    inputs_str = str(search.get("inputs") or "").lower()

    if "unit3d" in desc or "api/torrents/filter" in path_strs or "torrents/filter" in path_strs:
        return "UNIT3D"
    if "nexusphp" in desc or (
        "torrents.php" in path_strs and ("table.torrents" in row_sel or "incldead" in inputs_str)
    ):
        return "NexusPHP"
    if "gazelle" in desc or ("ajax.php" in path_strs and "browse" in inputs_str):
        return "Gazelle"
    if "rss" in resp_types or "xml" in resp_types or ("rss" in path_strs and not row_sel.startswith("table")):
        return "RSS/XML"
    if "json" in resp_types:
        return "JSON-API"
    if "xbtit" in desc or "index.php?page=torrents" in path_strs:
        return "XBTIT"
    if "tbdev" in desc or "tsse" in desc or "ts special edition" in desc:
        return "TBDev/TSSE"
    if any(k in desc for k in ("phpbb", "vbulletin", "xenforo", "discuz", "forum")):
        return "Forum/CMS"
    if "torrents.php" in path_strs or "browse.php" in path_strs:
        return "Classic-PHP-HTML"
    return "Custom-HTML"


def _detect_auth_mode(doc: dict[str, Any]) -> str:
    login = doc.get("login") if isinstance(doc.get("login"), dict) else {}
    settings = doc.get("settings") if isinstance(doc.get("settings"), list) else []
    setting_names = {str(s.get("name", "")).lower() for s in settings if isinstance(s, dict)}
    search = doc.get("search") if isinstance(doc.get("search"), dict) else {}
    headers_str = str(search.get("headers") or "").lower()

    if "bearer" in headers_str or "token" in setting_names:
        if "apikey" in setting_names or "api_key" in setting_names:
            return "apikey_bearer"
        return "token_bearer"
    if "apikey" in setting_names or "api_key" in setting_names or "x-api-key" in headers_str:
        return "apikey"
    method = str(login.get("method", "")).lower()
    if method == "cookie" or "cookie" in setting_names:
        return "cookie"
    if method in ("post", "form", "get") and ("username" in setting_names or "password" in setting_names):
        return f"login_{method}"
    if str(doc.get("type", "")).lower() == "public" and not login:
        return "none"
    return method or "none"


def _detect_protocol(doc: dict[str, Any], auth_mode: str, gaps: list[str]) -> str:
    search = doc.get("search") if isinstance(doc.get("search"), dict) else {}
    paths = search.get("paths") or []
    if not paths and search.get("path"):
        paths = [{"path": search["path"]}]
    resp_types: set[str] = set()
    for p in paths:
        if isinstance(p, dict):
            rt = str((p.get("response") or {}).get("type", "html")).lower()
            resp_types.add(rt or "html")

    if resp_types == {"xml"} or resp_types == {"rss"}:
        return "rss_feed"
    if "json" in resp_types:
        if auth_mode in ("apikey", "apikey_bearer"):
            gaps.append("json_declarative_extraction_missing_in_engine_v1")
            return "rest_api_key_v1"
        if auth_mode == "token_bearer":
            gaps.append("json_declarative_extraction_missing_in_engine_v1")
            return "rest_token_v1"
        if auth_mode in ("cookie", "login_post", "login_form"):
            gaps.append("json_declarative_extraction_missing_in_engine_v1")
            return "csrf_session_v1"
        gaps.append("json_declarative_extraction_missing_in_engine_v1")
        return "open_json_v1"
    if "xml" in resp_types:
        gaps.append("mixed_html_and_xml_paths")
    return "declarative_html"


def _extract_config_defaults(doc: dict[str, Any], gaps: list[str] | None = None) -> dict[str, Any]:
    """Extracts non-credential setting defaults, including Jackett `multi-select` list defaults."""
    defaults: dict[str, Any] = {}
    settings = doc.get("settings")
    if not isinstance(settings, list):
        return defaults
    for item in settings:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name", "")).strip()
        setting_type = str(item.get("type", "")).strip().lower()
        if setting_type == "multi-select" and gaps is not None:
            gaps.append("schema_compat_multi_select_setting")
        if not name or is_credential_param_name(name):
            continue
        if "default" in item and item["default"] is not None:
            raw_default = item["default"]
            if isinstance(raw_default, list):
                defaults[name] = ",".join(str(x) for x in raw_default if x is not None)
            else:
                defaults[name] = raw_default
    return defaults


def _norm_site_id(raw: Any, fallback: str) -> str:
    candidate = str(raw or fallback).strip().lower()
    candidate = re.sub(r"[^a-z0-9._-]", "-", candidate)
    candidate = candidate.lstrip("._-")
    if not candidate:
        candidate = "site"
    candidate = candidate[:64]
    if not SITE_ID_RE.match(candidate):
        candidate = "s-" + re.sub(r"[^a-z0-9-]", "", candidate)[:60]
    return candidate


def _norm_language(raw: Any) -> str:
    val = str(raw or "en").strip()
    if re.fullmatch(r"[A-Za-z][A-Za-z_-]{1,15}", val):
        return val
    cleaned = re.sub(r"[^A-Za-z_-]", "", val)
    if len(cleaned) >= 2 and cleaned[0].isalpha():
        return cleaned[:16]
    return "en"


def _norm_encoding(raw: Any) -> str | None:
    if not raw:
        return None
    val = str(raw).strip()
    if re.fullmatch(r"[A-Za-z0-9._+:-]{2,32}", val):
        return val
    return "UTF-8"


def _norm_field_name(raw: str) -> str:
    cleaned = re.sub(r"[^a-z0-9_]", "_", raw.strip().lower())
    if not cleaned:
        return "_field"
    if not (cleaned[0].islower() or cleaned[0] == "_"):
        cleaned = "_" + cleaned
    return cleaned[:48]


def _check_css_selector_gaps(selector: str, gaps: list[str]) -> None:
    lower = selector.lower()
    for pseudo in _CSS_UNSUPPORTED_PSEUDOS:
        if pseudo in lower:
            gaps.append(f"css_pseudo_{pseudo.strip(':(').replace('-', '_')}")
    for m in _NTH_ANB_RE.finditer(lower):
        arg = m.group(1).strip()
        if not arg.isdigit():
            gaps.append("css_nth_child_an_plus_b")


def _clean_row_selector(raw_selector: str, config_defaults: dict[str, Any], gaps: list[str]) -> str:
    sel = raw_selector.strip()
    if "{{" in sel:
        # Resolve simple config conditionals inside Cardigann row selectors (e.g. freeleech filter)
        gaps.append("row_selector_go_template")
        # Remove `{{ if .Config.freeleech }}...{{ else }}...{{ end }}` taking the default branch
        def _resolve_if(m: re.Match[str]) -> str:
            cond = m.group(1).strip()
            then_part = m.group(2)
            else_part = m.group(3) or ""
            cm = re.fullmatch(r"\.Config\.([A-Za-z0-9_]+)", cond)
            if cm:
                return then_part if bool(config_defaults.get(cm.group(1), False)) else else_part
            return else_part or then_part

        sel = re.sub(
            r"\{\{\s*if\s+([^}]+)\}\}(.*?)(?:\{\{\s*else\s*\}\}(.*?))?\{\{\s*end\s*\}\}",
            _resolve_if,
            sel,
            flags=re.DOTALL,
        )
        sel = re.sub(r"\{\{[^}]*\}\}", "", sel)
    sel = " ".join(sel.split())
    _check_css_selector_gaps(sel, gaps)
    if len(sel.encode("utf-8")) > MAX_RULE_PATTERN_BYTES:
        gaps.append("list_selector_truncated_512b")
        sel = sel.encode("utf-8")[:MAX_RULE_PATTERN_BYTES].decode("utf-8", errors="ignore").strip()
    return sel


def _has_go_template(text: str) -> bool:
    return "{{" in text or "}}" in text


def _contains_go_credential_expr(text: str) -> bool:
    if contains_credential_literal(text):
        return True
    if not _has_go_template(text):
        return False
    for m in re.finditer(r"\{\{(.*?)\}\}", text, flags=re.DOTALL):
        inner = m.group(1)
        for cm in _GO_CONFIG_REF_RE.finditer(inner):
            key = cm.group(1).lower()
            if is_credential_param_name(key) or key in SENSITIVE_QUERY_KEYS:
                return True
    return False


def _contains_disallowed_external_url(value: str, allowed_domains: set[str] | None) -> bool:
    for m in _HTTP_URL_RE.finditer(value):
        raw_url = m.group(0)
        if raw_url.lower().startswith("http://"):
            return True
        try:
            parsed = urlsplit(raw_url)
            host = (parsed.hostname or "").lower()
            port = parsed.port
        except ValueError:
            return True
        if port not in (None, 443) or not host:
            return True
        if allowed_domains is None or host not in allowed_domains:
            return True
    return False


def _tokenize_go_template_simple(text: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    pos = 0
    n = len(text)
    while pos < n:
        idx = text.find("{{", pos)
        if idx < 0:
            out.append(("lit", text[pos:]))
            break
        if idx > pos:
            out.append(("lit", text[pos:idx]))
        end = text.find("}}", idx + 2)
        if end < 0:
            out.append(("lit", text[idx:]))
            break
        inner = text[idx + 2 : end].strip()
        if inner.startswith("-"):
            inner = inner[1:].strip()
        if inner.endswith("-"):
            inner = inner[:-1].strip()
        out.append(("tag", inner))
        pos = end + 2
    return out


def _split_go_args(expr: str) -> list[str]:
    """Splits a Go template expression into top-level tokens preserving parentheses and quotes."""
    tokens: list[str] = []
    i = 0
    n = len(expr)
    while i < n:
        while i < n and expr[i].isspace():
            i += 1
        if i >= n:
            break
        ch = expr[i]
        if ch == "(":
            depth = 1
            start = i
            i += 1
            in_quote: str | None = None
            while i < n and depth > 0:
                c = expr[i]
                if in_quote:
                    if c == "\\" and i + 1 < n:
                        i += 2
                        continue
                    if c == in_quote:
                        in_quote = None
                elif c in ('"', "'"):
                    in_quote = c
                elif c == "(":
                    depth += 1
                elif c == ")":
                    depth -= 1
                i += 1
            tokens.append(expr[start:i])
        elif ch in ('"', "'"):
            quote = ch
            start = i
            i += 1
            while i < n:
                c = expr[i]
                if c == "\\" and i + 1 < n:
                    i += 2
                    continue
                i += 1
                if c == quote:
                    break
            tokens.append(expr[start:i])
        else:
            start = i
            while i < n and not expr[i].isspace():
                i += 1
            tokens.append(expr[start:i])
    return tokens


def _go_is_truthy(val: Any) -> bool:
    if isinstance(val, bool):
        return val
    if val is None:
        return False
    if isinstance(val, (int, float)):
        return val != 0
    if isinstance(val, str):
        return val != ""
    if isinstance(val, (list, dict)):
        return len(val) > 0
    return bool(val)


def _eval_go_expr(
    expr: str,
    env: dict[str, Any],
    config_defaults: dict[str, Any],
) -> Any:
    s = expr.strip()
    if not s:
        return ""
    while s.startswith("(") and s.endswith(")"):
        parts = _split_go_args(s)
        if len(parts) == 1 and parts[0] == s:
            s = s[1:-1].strip()
        else:
            break

    args = _split_go_args(s)
    if not args:
        return ""

    if len(args) == 1:
        tok = args[0]
        if tok == ".False":
            return False
        if tok == ".True":
            return True
        if tok in (".Keywords", ".Query.Keywords", ".Query.Q"):
            return env.get("keywords", "")
        if tok in (".Query.IMDBID", ".Query.IMDBIDShort"):
            return env.get("imdbid", "")
        if tok == ".Query.Page":
            return "{page}"
        if tok.startswith(".Query."):
            return ""
        if tok.startswith(".Config."):
            key = tok[8:]
            if key == "sitelink" or is_credential_param_name(key) or key.lower() in SENSITIVE_QUERY_KEYS:
                return ""
            val = config_defaults.get(key, "")
            if isinstance(val, list):
                return ",".join(str(x) for x in val if x is not None)
            return val
        if (tok.startswith('"') and tok.endswith('"')) or (tok.startswith("'") and tok.endswith("'")):
            return tok[1:-1]
        return ""

    op = args[0]
    rest = args[1:]
    if op == "not" and rest:
        return not _go_is_truthy(_eval_go_expr(rest[0], env, config_defaults))
    if op == "and":
        result: Any = True
        for item in rest:
            result = _eval_go_expr(item, env, config_defaults)
            if not _go_is_truthy(result):
                return False
        return result
    if op == "or":
        for item in rest:
            val = _eval_go_expr(item, env, config_defaults)
            if _go_is_truthy(val):
                return val
        return False
    if op in ("eq", "ne") and len(rest) >= 2:
        lhs = _eval_go_expr(rest[0], env, config_defaults)
        rhs = _eval_go_expr(rest[1], env, config_defaults)
        if isinstance(lhs, bool) or isinstance(rhs, bool):
            equal = _go_is_truthy(lhs) == _go_is_truthy(rhs)
        else:
            equal = str(lhs) == str(rhs)
        return equal if op == "eq" else not equal
    return ""


def _render_go_param_tokens(
    tokens: list[tuple[str, str]],
    idx: int,
    env: dict[str, Any],
    config_defaults: dict[str, Any],
    *,
    stop_on_else_end: bool,
) -> tuple[str, int]:
    out: list[str] = []
    while idx < len(tokens):
        kind, val = tokens[idx]
        if kind == "lit":
            out.append(val)
            idx += 1
            continue
        if val in ("else", "end") or _GO_ELSE_IF_RE.match(val):
            if stop_on_else_end:
                return "".join(out), idx
            idx += 1
            continue
        if val.startswith("if "):
            branches: list[tuple[str, str]] = []
            cond_expr = val[3:].strip()
            body_text, idx = _render_go_param_tokens(
                tokens, idx + 1, env, config_defaults, stop_on_else_end=True
            )
            branches.append((cond_expr, body_text))
            while idx < len(tokens) and tokens[idx][0] == "tag":
                m_elif = _GO_ELSE_IF_RE.match(tokens[idx][1])
                if not m_elif:
                    break
                elif_cond = m_elif.group(1).strip()
                elif_body, idx = _render_go_param_tokens(
                    tokens, idx + 1, env, config_defaults, stop_on_else_end=True
                )
                branches.append((elif_cond, elif_body))
            else_text = ""
            if idx < len(tokens) and tokens[idx] == ("tag", "else"):
                else_text, idx = _render_go_param_tokens(
                    tokens, idx + 1, env, config_defaults, stop_on_else_end=True
                )
            if idx < len(tokens) and tokens[idx] == ("tag", "end"):
                idx += 1
            chosen = else_text
            for b_cond, b_text in branches:
                if _go_is_truthy(_eval_go_expr(b_cond, env, config_defaults)):
                    chosen = b_text
                    break
            out.append(chosen)
            continue
        if val.startswith("range "):
            _, idx = _render_go_param_tokens(
                tokens, idx + 1, env, config_defaults, stop_on_else_end=True
            )
            if idx < len(tokens) and tokens[idx] == ("tag", "end"):
                idx += 1
            continue
        evaluated = _eval_go_expr(val, env, config_defaults)
        if evaluated is not None and not isinstance(evaluated, bool):
            out.append(str(evaluated))
        idx += 1
    return "".join(out), idx


def _resolve_go_path_or_param(
    raw: str,
    config_defaults: dict[str, Any],
    gaps: list[str],
    redacted_counter: list[int],
    *,
    param_name: str | None = None,
) -> str:
    text = str(raw).replace("\r\n", " ").replace("\n", " ").strip()
    if "{{" not in text:
        return text

    # Strip credential query interpolations (e.g. &passkey={{ .Config.passkey }})
    def _strip_cred_query(m: re.Match[str]) -> str:
        redacted_counter[0] += 1
        return "?" if m.group(0).startswith("?") else ""

    text = _GO_CRED_QUERY_RE.sub(_strip_cred_query, text)
    if text.endswith("?"):
        text = text[:-1]
    text = text.replace("?&", "?")

    # Strip standalone {{ .Config.<cred> }} interpolations
    def _strip_cred_cfg(m: re.Match[str]) -> str:
        key = m.group(1)
        if is_credential_param_name(key) or key.lower() in SENSITIVE_QUERY_KEYS:
            redacted_counter[0] += 1
            return ""
        return m.group(0)

    text = re.sub(r"\{\{\s*\.Config\.([A-Za-z0-9_]+)\s*\}\}", _strip_cred_cfg, text)

    if "{{" not in text:
        return text.strip()

    tokens = _tokenize_go_template_simple(text)
    kw_rendered, _ = _render_go_param_tokens(
        tokens,
        0,
        {"keywords": "{keyword}", "imdbid": ""},
        config_defaults,
        stop_on_else_end=False,
    )
    imdb_rendered, _ = _render_go_param_tokens(
        tokens,
        0,
        {"keywords": "", "imdbid": "{keyword}"},
        config_defaults,
        stop_on_else_end=False,
    )
    kw_val = kw_rendered.strip()
    imdb_val = imdb_rendered.strip()

    # Align with LanDrive html_engine.rs:144-150:
    # For `search_area`, Rust skips non-"0" values during keyword search and emits the value during IMDb search.
    # Preserving the constant IMDb mode code (e.g. "4") enables both keyword and IMDb search cleanly.
    if param_name == "search_area":
        if imdb_val != kw_val and imdb_val and "{keyword}" not in imdb_val:
            return imdb_val
        return kw_val

    if kw_val != imdb_val:
        gaps.append("search_param_dynamic_go_template")
    return kw_val


def _parse_category_encoding(inputs: dict[str, Any], gaps: list[str]) -> tuple[str | None, str | None, str | None]:
    """Extracts LanDrive `category.{field, delimiter, param}` from Cardigann `$raw` or `inputs`."""
    raw_expr = str(inputs.get("$raw") or "")
    # Pattern 1: `{{ range .Categories }}cat{{.}}=1&{{end}}` -> default NexusPHP `cat{id}=1` (param=None)
    if re.search(r"cat\{\{\s*\.\s*\}\}=1", raw_expr):
        return None, None, None
    # Pattern 2: `{{ range .Categories }}&categories[]={{.}}{{end}}` or `filter[category][in][]={{.}}`
    m_param = re.search(r"[?&]?([A-Za-z0-9_\[\]-]+)=\{\{\s*\.\s*\}\}", raw_expr)
    if m_param:
        pname = m_param.group(1)
        if not is_credential_param_name(pname) and len(pname) <= 64:
            return None, None, pname
    # Pattern 3: `join .Categories ","` inside an input parameter
    for k, v in inputs.items():
        if k == "$raw":
            continue
        vs = str(v)
        m_join = re.search(r'join\s+\.Categories\s+"([^"]{0,32})"', vs)
        if m_join and not is_credential_param_name(str(k)):
            return str(k)[:64], m_join.group(1), None
        if ".Categories" in vs and not is_credential_param_name(str(k)):
            return str(k)[:64], ",", None
    if raw_expr and ".Categories" in raw_expr:
        gaps.append("category_raw_range_template")
    return None, None, None


def _map_categories(doc: dict[str, Any], inputs: dict[str, Any], gaps: list[str]) -> dict[str, Any]:
    caps = doc.get("caps") if isinstance(doc.get("caps"), dict) else {}
    mappings = caps.get("categorymappings") or []
    cat_field, cat_delim, cat_param = _parse_category_encoding(inputs, gaps)

    movie: list[dict[str, Any]] = []
    tv: list[dict[str, Any]] = []
    music: list[dict[str, Any]] = []
    seen_movie: set[str] = set()
    seen_tv: set[str] = set()
    seen_music: set[str] = set()
    unmapped_buckets = 0

    for item in mappings:
        if not isinstance(item, dict) or item.get("id") is None:
            continue
        cid = str(item["id"]).strip()
        if not cid or len(cid.encode("utf-8")) > 64 or has_control_chars(cid) or contains_credential_literal(cid):
            continue
        cat_label = str(item.get("cat") or "").strip()[:128]
        desc_raw = item.get("desc")
        desc = str(desc_raw).strip()[:256] if desc_raw is not None else None
        if desc is not None and (has_control_chars(desc) or contains_credential_literal(desc)):
            desc = None
        if has_control_chars(cat_label) or contains_credential_literal(cat_label):
            cat_label = ""
        entry = {
            "id": cid,
            "cat": cat_label,
            "desc": desc,
            "param": None,
            "value": None,
        }
        cat_lower = cat_label.lower()
        placed = False
        if cat_lower.startswith("movies") or cat_lower == "movie":
            if cid not in seen_movie:
                if len(movie) < MAX_SITE_CATEGORY_ENTRIES:
                    movie.append(entry)
                    seen_movie.add(cid)
                else:
                    gaps.append("category_bucket_truncated_128")
            placed = True
        elif cat_lower.startswith("tv"):
            if cid not in seen_tv:
                if len(tv) < MAX_SITE_CATEGORY_ENTRIES:
                    tv.append(entry)
                    seen_tv.add(cid)
                else:
                    gaps.append("category_bucket_truncated_128")
            # Anime / Documentary also match movies in hybrid trackers when appropriate
            if ("anime" in cat_lower or "documentary" in cat_lower) and cid not in seen_movie:
                if len(movie) < MAX_SITE_CATEGORY_ENTRIES:
                    movie.append(entry)
                    seen_movie.add(cid)
            placed = True
        elif cat_lower.startswith("audio") or cat_lower.startswith("music"):
            if cid not in seen_music:
                if len(music) < MAX_SITE_CATEGORY_ENTRIES:
                    music.append(entry)
                    seen_music.add(cid)
                else:
                    gaps.append("category_bucket_truncated_128")
            placed = True
        if not placed:
            unmapped_buckets += 1

    if unmapped_buckets > 0:
        gaps.append("non_av_categories_no_bucket_in_engine_v1")

    return {
        "field": cat_field,
        "delimiter": cat_delim,
        "param": cat_param,
        "movie": movie,
        "tv": tv,
        "music": music,
    }


def _convert_cardigann_filter(
    raw_flt: Any,
    gaps: list[str],
    redacted_counter: list[int],
    *,
    allowed_domains: set[str] | None = None,
) -> dict[str, Any] | None:
    if not isinstance(raw_flt, dict):
        return None
    name = str(raw_flt.get("name", "")).strip().lower()
    args = raw_flt.get("args")

    if name in ("regexp", "re_search"):
        if isinstance(args, list) and args:
            pat = str(args[0])
            grp = int(args[1]) if len(args) > 1 and str(args[1]).isdigit() else 1 if "(" in pat else 0
        else:
            pat = str(args or "")
            # Cardigann `regexp` returns capture group 1 if present, else group 0
            grp = 1 if "(" in pat and not pat.startswith("(?:") else 0
        if _contains_go_credential_expr(pat):
            redacted_counter[0] += 1
            return None
        if _has_go_template(pat):
            gaps.append("filter_go_template_arg_unsupported_in_engine_v1")
            return None
        pat = normalize_rust_regex(pat)
        ok, _ = is_linear_safe_regex(pat)
        if not ok:
            gaps.append("filter_pcre_regex_unsupported_by_rust_regex")
            return None
        return {"name": "re_search", "pattern": pat, "group": grp}

    if name == "re_replace":
        if isinstance(args, list) and len(args) >= 2:
            src, dst = str(args[0]), str(args[1])
            if _contains_go_credential_expr(src) or _contains_go_credential_expr(dst):
                redacted_counter[0] += 1
                return None
            if _has_go_template(src) or _has_go_template(dst):
                gaps.append("filter_go_template_arg_unsupported_in_engine_v1")
                return None
            if _contains_disallowed_external_url(dst, allowed_domains) or "weserv.nl" in src.lower():
                gaps.append("filter_external_url_rejected")
                return None
            # Exact lossless conversion when pattern is a plain literal with no regex metacharacters
            if (
                not _REGEX_META_RE.search(src)
                and "$" not in dst
                and "\\" not in dst
                and len(src.encode("utf-8")) <= MAX_FILTER_ARG_BYTES
                and len(dst.encode("utf-8")) <= MAX_FILTER_ARG_BYTES
                and not has_control_chars(src)
                and not has_control_chars(dst)
                and not contains_credential_literal(src)
                and not contains_credential_literal(dst)
            ):
                return {"name": "replace", "from": src, "to": dst}
        gaps.append("filter_re_replace_missing_in_engine_v1")
        return None

    if name == "replace":
        if isinstance(args, list) and args:
            src = str(args[0])
            dst = str(args[1]) if len(args) > 1 else ""
        else:
            src = str(raw_flt.get("from", ""))
            dst = str(raw_flt.get("to", ""))
        if _contains_go_credential_expr(src) or _contains_go_credential_expr(dst):
            redacted_counter[0] += 1
            return None
        if _has_go_template(src) or _has_go_template(dst):
            gaps.append("filter_go_template_arg_unsupported_in_engine_v1")
            return None
        if _contains_disallowed_external_url(dst, allowed_domains) or "weserv.nl" in src.lower():
            gaps.append("filter_external_url_rejected")
            return None
        if (
            len(src.encode("utf-8")) > MAX_FILTER_ARG_BYTES
            or len(dst.encode("utf-8")) > MAX_FILTER_ARG_BYTES
            or has_control_chars(src)
            or has_control_chars(dst)
        ):
            gaps.append("filter_arg_rejected_bounds_or_cred")
            return None
        return {"name": "replace", "from": src, "to": dst}

    if name == "split":
        if isinstance(args, list) and args:
            sep = str(args[0])
            idx = int(args[1]) if len(args) > 1 else 0
        else:
            sep = str(raw_flt.get("separator", " "))
            idx = int(raw_flt.get("index", 0))
        if _contains_go_credential_expr(sep):
            redacted_counter[0] += 1
            return None
        if _has_go_template(sep):
            gaps.append("filter_go_template_arg_unsupported_in_engine_v1")
            return None
        if len(sep.encode("utf-8")) > MAX_FILTER_ARG_BYTES or has_control_chars(sep):
            return None
        return {"name": "split", "separator": sep, "index": idx}

    if name in ("trim", "strip"):
        return {"name": "strip"}

    if name in ("prepend", "appendleft", "append_left"):
        val = str(args if args is not None else "")
        if _contains_go_credential_expr(val):
            redacted_counter[0] += 1
            return None
        if _has_go_template(val):
            gaps.append("filter_go_template_arg_unsupported_in_engine_v1")
            return None
        if _contains_disallowed_external_url(val, allowed_domains):
            gaps.append("filter_external_url_rejected")
            return None
        if len(val.encode("utf-8")) > MAX_FILTER_ARG_BYTES or has_control_chars(val):
            return None
        return {"name": "append_left", "prefix": val}

    if name in ("append", "appendright", "append_right"):
        val = str(args if args is not None else "")
        if _contains_go_credential_expr(val):
            redacted_counter[0] += 1
            return None
        if _has_go_template(val):
            gaps.append("filter_go_template_arg_unsupported_in_engine_v1")
            return None
        if _contains_disallowed_external_url(val, allowed_domains):
            gaps.append("filter_external_url_rejected")
            return None
        if len(val.encode("utf-8")) > MAX_FILTER_ARG_BYTES or has_control_chars(val):
            return None
        return {"name": "append_right", "suffix": val}

    if name in ("querystring", "query_string"):
        key = str(args if args is not None else "").strip()
        if _contains_go_credential_expr(key) or is_credential_param_name(key):
            redacted_counter[0] += 1
            return None
        if _has_go_template(key):
            gaps.append("filter_go_template_arg_unsupported_in_engine_v1")
            return None
        if not key or len(key.encode("utf-8")) > MAX_FILTER_ARG_BYTES or has_control_chars(key):
            return None
        return {"name": "query_string", "key": key}

    if name == "dateparse":
        if args:
            gaps.append("filter_dateparse_format_arg_missing_in_engine_v1")
        return {"name": "date_parse"}

    if name in ("timeago", "fuzzytime", "timeparse"):
        gaps.append(f"filter_{name}_missing_in_engine_v1")
        return {"name": "date_parse"}

    if name in ("tolower", "lowercase", "lower"):
        return {"name": "lowercase"}

    if name in ("toupper", "uppercase", "upper"):
        return {"name": "uppercase"}

    if name in ("validate", "htmldecode", "urldecode", "urlencode", "diacritics"):
        gaps.append(f"filter_{name}_missing_in_engine_v1")
        return None

    # Cardigann v12 / Jackett schema.json base64 filter compatibility
    if name in ("base64decode", "base64encode"):
        gaps.append(f"filter_{name}_missing_in_engine_v1")
        return None

    gaps.append(f"filter_unknown_{name}")
    return None


def _convert_cardigann_fields(
    raw_fields: Any,
    config_defaults: dict[str, Any],
    gaps: list[str],
    redacted_counter: list[int],
    *,
    allowed_domains: set[str] | None = None,
) -> dict[str, Any]:
    if not isinstance(raw_fields, dict):
        return {}
    projected: dict[str, Any] = {}
    for raw_name, spec in raw_fields.items():
        if len(projected) >= MAX_SITE_FIELDS:
            gaps.append("fields_truncated_48")
            break
        fname = _norm_field_name(str(raw_name))
        if fname in projected:
            continue
        if not isinstance(spec, dict):
            continue

        if spec.get("optional"):
            gaps.append("field_optional_flag_missing_in_engine_v1")
        if spec.get("default") is not None:
            gaps.append("field_default_value_missing_in_engine_v1")

        selector: str | None = None
        if spec.get("selector") is not None:
            sel_raw = str(spec["selector"]).replace("\r\n", " ").replace("\n", " ").strip()
            if "{{" in sel_raw:
                sel_raw = _clean_row_selector(sel_raw, config_defaults, gaps)
            else:
                _check_css_selector_gaps(sel_raw, gaps)
            if len(sel_raw.encode("utf-8")) <= MAX_RULE_PATTERN_BYTES and not has_control_chars(sel_raw):
                selector = sel_raw
            elif sel_raw:
                gaps.append("field_selector_exceeded_512b")

        attribute: str | None = None
        if spec.get("attribute") is not None:
            attr_raw = str(spec["attribute"]).strip()
            if attr_raw and len(attr_raw.encode("utf-8")) <= 64 and not has_control_chars(attr_raw):
                attribute = attr_raw

        remove: str | None = None
        if spec.get("remove") is not None:
            rem_raw = str(spec["remove"]).strip()
            if rem_raw and len(rem_raw.encode("utf-8")) <= MAX_RULE_PATTERN_BYTES and not has_control_chars(rem_raw):
                remove = rem_raw

        case_map: dict[str, str] = {}
        if isinstance(spec.get("case"), dict):
            for ck, cv in spec["case"].items():
                if len(case_map) >= MAX_CASE_MAP_ENTRIES:
                    gaps.append("case_map_truncated_32")
                    break
                ks = str(ck).strip()
                vs = str(cv).strip()
                if _contains_go_credential_expr(ks) or _contains_go_credential_expr(vs):
                    redacted_counter[0] += 1
                    continue
                if _has_go_template(ks) or _has_go_template(vs):
                    gaps.append("case_map_go_template_unsupported_in_engine_v1")
                    continue
                if _contains_disallowed_external_url(vs, allowed_domains):
                    gaps.append("case_map_external_url_rejected")
                    continue
                if (
                    len(ks.encode("utf-8")) <= MAX_RULE_PATTERN_BYTES
                    and len(vs.encode("utf-8")) <= 64
                    and not has_control_chars(ks)
                    and not has_control_chars(vs)
                ):
                    case_map[ks] = vs

        template_ast = None
        if spec.get("text") is not None:
            template_ast = compile_go_template(
                str(spec["text"]),
                config_defaults=config_defaults,
                gaps=gaps,
                redacted_counter=redacted_counter,
            )

        filters: list[dict[str, Any]] = []
        raw_flts = spec.get("filters") or []
        if isinstance(raw_flts, list):
            if len(raw_flts) > MAX_FIELD_FILTERS:
                gaps.append("field_filters_exceeded_16")
            for rf in raw_flts:
                conv = _convert_cardigann_filter(
                    rf,
                    gaps,
                    redacted_counter,
                    allowed_domains=allowed_domains,
                )
                if conv is not None:
                    if len(filters) < MAX_FIELD_FILTERS:
                        filters.append(conv)
                    else:
                        gaps.append("field_filters_truncated_16")

        projected[fname] = {
            "selector": selector,
            "selectors": [],
            "attribute": attribute,
            "remove": remove,
            "index": None,
            "contents": None,
            "case_map": case_map,
            "template": template_ast,
            "filters": filters,
        }
    return projected


def convert_cardigann_site(
    doc: Any,
    *,
    source_file: str,
    allow_test_invalid: bool = False,
) -> ConversionResult:
    """Converts a single parsed Cardigann YAML mapping into a validated SitePackCatalog v1 SiteDefinition."""
    if not isinstance(doc, dict):
        return ConversionResult(
            source_file=source_file,
            site_id="unknown",
            name="unknown",
            source_format="cardigann",
            framework="unknown",
            access_type="unknown",
            language="en",
            protocol="declarative_html",
            auth_mode="none",
            status="failed",
            reason="root YAML document is not a mapping",
        )

    site_id = _norm_site_id(doc.get("id"), source_file.rsplit("/", 1)[-1].removesuffix(".yml"))
    raw_name = str(doc.get("name") or site_id).strip()
    name = " ".join(raw_name.split())[:128] or site_id
    access_type = str(doc.get("type") or "private").strip().lower()
    language = _norm_language(doc.get("language"))
    framework = classify_cardigann_framework(doc)
    auth_mode = _detect_auth_mode(doc)
    gaps: list[str] = []
    redacted_counter = [0]

    # 1) Domains (strict HTTPS + public DNS SSRF boundary — fail-closed!)
    raw_links = doc.get("links") or []
    raw_legacy = doc.get("legacylinks") or []
    if not isinstance(raw_links, list) or not raw_links:
        return ConversionResult(
            source_file=source_file,
            site_id=site_id,
            name=name,
            source_format="cardigann",
            framework=framework,
            access_type=access_type,
            language=language,
            protocol="declarative_html",
            auth_mode=auth_mode,
            status="rejected_security",
            reason="no links declared",
        )

    valid_domains: list[str] = []
    rejection_reasons: list[str] = []
    for u in raw_links:
        try:
            d = normalize_public_domain(str(u), allow_test_invalid=allow_test_invalid)
            if d not in valid_domains:
                valid_domains.append(d)
        except SecurityRejectionError as exc:
            rejection_reasons.append(f"{u}: {exc}")

    if not valid_domains:
        return ConversionResult(
            source_file=source_file,
            site_id=site_id,
            name=name,
            source_format="cardigann",
            framework=framework,
            access_type=access_type,
            language=language,
            protocol="declarative_html",
            auth_mode=auth_mode,
            status="rejected_security",
            reason="; ".join(rejection_reasons) or "no valid public HTTPS domain",
        )

    for u in raw_legacy if isinstance(raw_legacy, list) else []:
        try:
            d = normalize_public_domain(str(u), allow_test_invalid=allow_test_invalid)
            if d not in valid_domains:
                valid_domains.append(d)
        except SecurityRejectionError:
            pass

    primary_domain = valid_domains[0]
    ext_domains = valid_domains[1:]
    if len(ext_domains) > MAX_SITE_MIRROR_DOMAINS:
        ext_domains = ext_domains[:MAX_SITE_MIRROR_DOMAINS]
        gaps.append("ext_domains_truncated_32")

    # 2) Protocol & config defaults (supporting Cardigann multi-select list defaults)
    protocol = _detect_protocol(doc, auth_mode, gaps)
    config_defaults = _extract_config_defaults(doc, gaps)

    # 3) Login path (credential-free; accepts both login.test.{path,selector} and path-only login.test)
    login_obj = doc.get("login") if isinstance(doc.get("login"), dict) else {}
    login_test = login_obj.get("test") if isinstance(login_obj.get("test"), dict) else {}
    raw_login_path = login_obj.get("path") or login_test.get("path")
    login_path: str | None = None
    if raw_login_path:
        try:
            lp = _resolve_go_path_or_param(str(raw_login_path), config_defaults, gaps, redacted_counter)
            if lp:
                login_path = sanitize_relative_path(lp, redacted_counter)
        except SecurityRejectionError:
            login_path = None

    # 4) Search paths & params
    search_obj = doc.get("search") if isinstance(doc.get("search"), dict) else {}
    if search_obj.get("headers"):
        gaps.append("search_custom_headers_missing_in_engine_v1")
    if search_obj.get("keywordsfilters"):
        gaps.append("search_keywordsfilters_missing_in_engine_v1")
    download_obj = doc.get("download")
    if download_obj:
        gaps.append("two_step_download_selector_missing_in_engine_v1")
        if isinstance(download_obj, dict) and download_obj.get("headers"):
            gaps.append("download_headers_missing_in_engine_v1")

    raw_paths = search_obj.get("paths") or []
    if not raw_paths and search_obj.get("path"):
        raw_paths = [{"path": search_obj["path"]}]

    search_paths: list[dict[str, Any]] = []
    rss_feed_path: str | None = None
    for entry in raw_paths[:MAX_SITE_SEARCH_PATHS]:
        if not isinstance(entry, dict) or not entry.get("path"):
            continue
        resolved_path = _resolve_go_path_or_param(str(entry["path"]), config_defaults, gaps, redacted_counter)
        if not resolved_path:
            resolved_path = "/"
        try:
            clean_path = sanitize_relative_path(resolved_path, redacted_counter)
        except SecurityRejectionError:
            gaps.append("search_path_sanitized_fallback")
            clean_path = "/"
        raw_method = str(entry.get("method") or "get").strip().lower()
        if "{{" in raw_method:
            gaps.append("search_path_dynamic_method")
            method: str | None = "get"
        elif raw_method in ("get", "post"):
            method = raw_method
        else:
            method = "get"
        if rss_feed_path is None and protocol == "rss_feed":
            rss_feed_path = clean_path
        search_paths.append({
            "path": clean_path,
            "media_type": "all",
            "method": method,
        })

    raw_inputs = search_obj.get("inputs") if isinstance(search_obj.get("inputs"), dict) else {}
    search_params: dict[str, str] = {}
    for k, v in sorted(raw_inputs.items(), key=lambda kv: str(kv[0])):
        ks = str(k).strip()
        if not ks or ks == "$raw":
            continue
        if is_credential_param_name(ks):
            redacted_counter[0] += 1
            continue
        if len(ks.encode("utf-8")) > 64 or has_control_chars(ks):
            continue
        if isinstance(v, list):
            vs = ",".join(str(x) for x in v)
        elif v is None:
            vs = ""
        else:
            vs = _resolve_go_path_or_param(
                str(v),
                config_defaults,
                gaps,
                redacted_counter,
                param_name=ks,
            )
        if contains_credential_literal(vs):
            redacted_counter[0] += 1
            continue
        if len(vs.encode("utf-8")) > 256 or has_control_chars(vs):
            vs = "".join(" " if (ord(ch) < 32 or ord(ch) == 127) else ch for ch in vs)
            vs = vs.encode("utf-8")[:256].decode("utf-8", errors="ignore")
        if len(search_params) < MAX_SITE_SEARCH_PARAMS:
            search_params[ks] = vs
        else:
            gaps.append("search_params_truncated_32")

    # 5) Categories
    category = _map_categories(doc, raw_inputs, gaps)

    # 6) Rows & fields
    rows_obj = search_obj.get("rows") if isinstance(search_obj.get("rows"), dict) else {}
    if rows_obj.get("after"):
        gaps.append("rows_after_offset_missing_in_engine_v1")
    if rows_obj.get("attribute"):
        gaps.append("rows_json_attribute_missing_in_engine_v1")
    if rows_obj.get("filters"):
        gaps.append("rows_filters_andmatch_missing_in_engine_v1")
    if rows_obj.get("multiple"):
        gaps.append("rows_multiple_merge_missing_in_engine_v1")

    list_selector = _clean_row_selector(str(rows_obj.get("selector") or ""), config_defaults, gaps)
    if protocol == "declarative_html" and not list_selector:
        # Fallback for edge HTML sites that omit rows.selector
        list_selector = "table > tbody > tr"
        gaps.append("missing_rows_selector_fallback")

    fields = _convert_cardigann_fields(
        search_obj.get("fields"),
        config_defaults,
        gaps,
        redacted_counter,
        allowed_domains=set(valid_domains),
    )

    # 7) Rate limit (honoring requestDelay when declared)
    req_delay = doc.get("requestDelay")
    try:
        min_delay = max(2, min(60, int(float(req_delay)))) if req_delay is not None else 2
    except (TypeError, ValueError):
        min_delay = 2
    rate_limit = {
        "interval_secs": 60,
        "max_requests": 15,
        "min_delay_secs": min_delay,
        "timeout_secs": 20,
    }

    # 8) Optional RSS spec for xml/rss sites
    rss_spec = None
    if protocol == "rss_feed":
        rss_spec = {
            "feed_path": rss_feed_path,
            "preserve_params": [],
            "credential_params": ["passkey", "apikey", "token"] if access_type != "public" else [],
            "expired_markers": [],
            "fields": {},
        }

    # 9) Assemble canonical SiteDefinition
    site_def: dict[str, Any] = {
        "id": site_id,
        "name": name,
        "domain": f"https://{primary_domain}/",
        "ext_domains": ext_domains,
        "public": access_type == "public",
        "language": language,
        "encoding": _norm_encoding(doc.get("encoding")),
        "media_type": "all",
        "protocol": protocol,
        "result_num": 100,
        "login_path": login_path,
        "search": {
            "paths": search_paths,
            "params": search_params,
            "batch": None,
            "imdbid_format": None,
            "result_media_type": None,
        },
        "browse": None,
        "category": category,
        "torrents": {
            "list_selector": list_selector,
            "fields": fields,
        },
        "rss": rss_spec,
        "rate_limit": rate_limit,
        "promotion_rules": {
            "default_download_percent": 100,
            "default_upload_percent": 100,
            "free_tags": [],
            "half_tags": [],
            "double_upload_tags": [],
            "hr_tags": [],
        },
    }

    try:
        validate_site_definition(site_def, allow_test_invalid=allow_test_invalid)
    except ValidationError as exc:
        return ConversionResult(
            source_file=source_file,
            site_id=site_id,
            name=name,
            source_format="cardigann",
            framework=framework,
            access_type=access_type,
            language=language,
            protocol=protocol,
            auth_mode=auth_mode,
            status="failed",
            reason=str(exc),
            redacted_count=redacted_counter[0],
            engine_gaps=sorted(set(gaps)),
            domains=[primary_domain, *ext_domains],
        )

    unique_gaps = sorted(set(gaps))
    return ConversionResult(
        source_file=source_file,
        site_id=site_id,
        name=name,
        source_format="cardigann",
        framework=framework,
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
