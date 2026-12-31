"""SafeTemplateExpr compiler supporting both compat-site-schema Jinja-subset and Cardigann Go-template subset.

Produces strictly validated, non-Turing-complete `SafeTemplateExpr` ASTs matching
SafeTemplateExpr AST (<= 64 nodes, <= 8 depth, zero credential interpolation).
Also provides safe Jinja-subset -> Cardigann Go-template translation for sanitized exports.
"""

from __future__ import annotations

import copy
import re
from typing import Any

from landrive_pt_sites.models import (
    FIELD_NAME_RE,
    MAX_TEMPLATE_DEPTH,
    MAX_TEMPLATE_NODES,
    ValidationError,
    validate_template_ast,
)
from landrive_pt_sites.security import (
    contains_credential_literal,
    has_control_chars,
    is_credential_param_name,
)

MAX_TEMPLATE_BYTES = 1024

_FORBIDDEN_TEMPLATE_SUBSTRINGS = ("__", "cycler", "lipsum", "namespace")
_FORBIDDEN_TEMPLATE_TOKENS = frozenset({
    "import",
    "eval",
    "exec",
    "for",
    "macro",
    "set",
    "include",
    "extends",
})

# Strips credential query pairs injected by Cardigann templates (e.g. &passkey={{ .Config.passkey }})
_GO_CRED_QUERY_RE = re.compile(
    r"(?i)(?:[?&])(?:passkey|rsskey|authkey|torrent_pass|apikey|api_key|token|sign|sig|cookie|secret|password)\s*=\s*\{\{[^}]*\}\}"
)
_GO_SITELINK_PREFIX_RE = re.compile(r"^\{\{\s*\.Config\.sitelink\s*\}\}/?")
_GO_ELSE_IF_RE = re.compile(r"^else\s+if\s+(.+)$")


class TemplateCompileError(ValueError):
    """Raised when a template uses disallowed syntax or cannot be represented safely."""


def _contains_forbidden(tag_body: str) -> bool:
    lowered = tag_body.lower()
    if any(bad in lowered for bad in _FORBIDDEN_TEMPLATE_SUBSTRINGS):
        return True
    for tok in re.split(r"[^a-z0-9_]+", lowered):
        if tok in _FORBIDDEN_TEMPLATE_TOKENS:
            return True
    return False


def _collapse(parts: list[dict[str, Any]]) -> dict[str, Any]:
    merged: list[dict[str, Any]] = []
    for p in parts:
        if p.get("kind") == "literal" and p.get("value") == "":
            continue
        if (
            p.get("kind") == "literal"
            and merged
            and merged[-1].get("kind") == "literal"
            and len((merged[-1]["value"] + p["value"]).encode("utf-8")) <= 256
        ):
            merged[-1] = {"kind": "literal", "value": merged[-1]["value"] + p["value"]}
        else:
            merged.append(p)
    if not merged:
        return {"kind": "literal", "value": ""}
    if len(merged) == 1:
        return merged[0]
    return {"kind": "concat", "parts": merged}


# ---------------------------------------------------------------------------
# 1) Compat-site-schema / Jinja-subset compiler
# ---------------------------------------------------------------------------


def compile_jinja_template(raw: str) -> dict[str, Any]:
    if not isinstance(raw, str) or len(raw.encode("utf-8")) > MAX_TEMPLATE_BYTES or has_control_chars(raw):
        raise TemplateCompileError("template text invalid or oversized")
    parts, rest = _parse_jinja_segment(raw, in_if=False)
    if rest:
        raise TemplateCompileError("unexpected trailing template block")
    ast = _collapse(parts)
    try:
        validate_template_ast(ast)
    except ValidationError as exc:
        raise TemplateCompileError(str(exc)) from exc
    return ast


def _render_ast_to_go_template(node: dict[str, Any]) -> str:
    """Renders a validated `SafeTemplateExpr` AST into Cardigann Go `text/template` syntax."""
    kind = node["kind"]
    if kind == "literal":
        return str(node["value"])
    if kind == "field_ref":
        return "{{ .Result." + node["field"] + " }}"
    if kind == "concat":
        return "".join(_render_ast_to_go_template(p) for p in node["parts"])
    if kind == "coalesce":
        choices = node.get("choices") or []
        if not choices:
            return ""
        if all(p.get("kind") == "field_ref" for p in choices):
            return "{{ or " + " ".join(f".Result.{p['field']}" for p in choices) + " }}"
        # Render mixed field_ref/literal coalesce as nested Cardigann `if` chain so fallbacks round-trip cleanly.
        rendered = _render_ast_to_go_template(choices[-1])
        for choice in reversed(choices[:-1]):
            if choice.get("kind") == "field_ref":
                f = choice["field"]
                rendered = f"{{{{ if .Result.{f} }}}}{{{{ .Result.{f} }}}}{{{{ else }}}}{rendered}{{{{ end }}}}"
            else:
                rendered = _render_ast_to_go_template(choice)
        return rendered
    if kind == "if_non_empty":
        then_s = _render_ast_to_go_template(node["then_branch"])
        if node.get("else_branch") is not None:
            else_s = _render_ast_to_go_template(node["else_branch"])
            return f"{{{{ if .Result.{node['field']} }}}}{then_s}{{{{ else }}}}{else_s}{{{{ end }}}}"
        return f"{{{{ if .Result.{node['field']} }}}}{then_s}{{{{ end }}}}"
    if kind == "filter":
        inner = _render_ast_to_go_template(node["expr"])
        flt = node["filter"]
        op = flt["op"]
        if op == "replace" and node["expr"].get("kind") == "field_ref":
            src = flt["from"].replace('"', '\\"')
            dst = flt["to"].replace('"', '\\"')
            return f'{{{{ re_replace .Result.{node["expr"]["field"]} "{src}" "{dst}" }}}}'
        return inner
    return ""


def jinja_template_to_go_template(raw: str) -> str:
    """Safely converts a bounded Jinja-subset template into Cardigann Go `text/template` text."""
    ast = compile_jinja_template(raw)
    return _render_ast_to_go_template(ast)


def _parse_jinja_segment(text: str, *, in_if: bool) -> tuple[list[dict[str, Any]], str]:
    parts: list[dict[str, Any]] = []
    cursor = text
    while cursor:
        expr_idx = cursor.find("{{")
        stmt_idx = cursor.find("{%")
        cands = [(i, True) for i in (expr_idx,) if i >= 0] + [(i, False) for i in (stmt_idx,) if i >= 0]
        if not cands:
            parts.append({"kind": "literal", "value": cursor})
            return parts, ""
        pos, is_expr = min(cands, key=lambda pair: pair[0])
        if pos > 0:
            parts.append({"kind": "literal", "value": cursor[:pos]})
        cursor = cursor[pos:]
        if is_expr:
            end = cursor.find("}}")
            if end < 0:
                raise TemplateCompileError("unclosed template expression")
            parts.append(_parse_jinja_expr(cursor[2:end].strip()))
            cursor = cursor[end + 2 :]
        else:
            end = cursor.find("%}")
            if end < 0:
                raise TemplateCompileError("unclosed template statement")
            stmt = cursor[2:end].strip()
            if _contains_forbidden(stmt):
                raise TemplateCompileError(f"unsafe template statement '{stmt}'")
            after = cursor[end + 2 :]
            if stmt in ("else", "endif"):
                if not in_if:
                    raise TemplateCompileError(f"unexpected template statement '{stmt}'")
                return parts, cursor
            if stmt.startswith("if "):
                cond_fields = _parse_jinja_or_condition(stmt[3:].strip())
                then_parts, tail = _parse_jinja_segment(after, in_if=True)
                after_else = _strip_jinja_stmt(tail, "else")
                else_node: dict[str, Any] | None = None
                if after_else is not None:
                    else_parts, end_tail = _parse_jinja_segment(after_else, in_if=True)
                    after_endif = _strip_jinja_stmt(end_tail, "endif")
                    if after_endif is None:
                        raise TemplateCompileError("missing endif")
                    else_node = _collapse(else_parts)
                    cursor = after_endif
                else:
                    after_endif = _strip_jinja_stmt(tail, "endif")
                    if after_endif is None:
                        raise TemplateCompileError("missing endif")
                    cursor = after_endif

                then_node = _collapse(then_parts)
                parts.append(_build_jinja_if_node(cond_fields, then_node, else_node))
            else:
                raise TemplateCompileError(f"unsupported template statement '{stmt}'")
    if in_if:
        raise TemplateCompileError("unclosed if block")
    return parts, ""


def _build_jinja_if_node(
    cond_fields: list[str],
    then_node: dict[str, Any],
    else_node: dict[str, Any] | None,
) -> dict[str, Any]:
    if len(cond_fields) == 1:
        return {
            "kind": "if_non_empty",
            "field": cond_fields[0],
            "then_branch": then_node,
            "else_branch": else_node,
        }
    # Collapse `{% if a or b %}{{ a if a else b }}{% else %}fallback{% endif %}` into a clean coalesce node.
    if (
        then_node.get("kind") == "coalesce"
        and [
            c.get("field")
            for c in then_node.get("choices", [])
            if isinstance(c, dict) and c.get("kind") == "field_ref"
        ]
        == cond_fields
        and len(then_node.get("choices", [])) == len(cond_fields)
    ):
        choices = list(then_node["choices"])
        if else_node is not None:
            choices.append(else_node)
        return {"kind": "coalesce", "choices": choices}

    acc: dict[str, Any] | None = else_node
    for fname in reversed(cond_fields):
        acc = {
            "kind": "if_non_empty",
            "field": fname,
            "then_branch": copy.deepcopy(then_node),
            "else_branch": acc,
        }
    assert acc is not None
    return acc


def _strip_jinja_stmt(text: str, keyword: str) -> str | None:
    if not text.startswith("{%"):
        return None
    end = text.find("%}")
    if end < 0:
        return None
    if text[2:end].strip() == keyword:
        return text[end + 2 :]
    return None


def _split_outside_quotes(text: str, delimiter_re: re.Pattern[str]) -> list[str]:
    """Splits `text` by `delimiter_re` only outside single/double quotes and brackets."""
    parts: list[str] = []
    start = 0
    i = 0
    n = len(text)
    in_quote: str | None = None
    bracket_depth = 0
    paren_depth = 0
    while i < n:
        ch = text[i]
        if in_quote:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
            i += 1
            continue
        if ch in ("'", '"'):
            in_quote = ch
            i += 1
            continue
        if ch == "[":
            bracket_depth += 1
            i += 1
            continue
        if ch == "]" and bracket_depth > 0:
            bracket_depth -= 1
            i += 1
            continue
        if ch == "(":
            paren_depth += 1
            i += 1
            continue
        if ch == ")" and paren_depth > 0:
            paren_depth -= 1
            i += 1
            continue
        if bracket_depth == 0 and paren_depth == 0:
            m = delimiter_re.match(text, i)
            if m:
                parts.append(text[start:i])
                i = m.end()
                start = i
                continue
        i += 1
    parts.append(text[start:])
    return parts


_JINJA_OR_SEP_RE = re.compile(r"\s+or\s+")
_JINJA_IF_SEP_RE = re.compile(r"\s+if\s+")
_JINJA_ELSE_SEP_RE = re.compile(r"\s+else\s+")
_JINJA_PLUS_SEP_RE = re.compile(r"\s*\+\s*")
_JINJA_PIPE_SEP_RE = re.compile(r"\|")
_JINJA_BRACKET_FIELD_RE = re.compile(r"^fields\[\s*(['\"])([A-Za-z0-9_]+)\1\s*\]$")


def _parse_jinja_or_condition(cond: str) -> list[str]:
    if _contains_forbidden(cond):
        raise TemplateCompileError(f"unsafe template condition '{cond}'")
    terms = [t.strip() for t in _split_outside_quotes(cond, _JINJA_OR_SEP_RE)]
    if not terms or any(not t for t in terms):
        raise TemplateCompileError(f"invalid template condition '{cond}'")
    return [_parse_jinja_field(t) for t in terms]


def _parse_jinja_expr(inner: str) -> dict[str, Any]:
    s = inner.strip()
    if _contains_forbidden(s):
        raise TemplateCompileError(f"unsafe template expression '{s}'")

    # 1) Inline ternary: `<then> if <cond> else <else>`
    if_parts = _split_outside_quotes(s, _JINJA_IF_SEP_RE)
    if len(if_parts) == 2:
        then_raw = if_parts[0].strip()
        else_parts = _split_outside_quotes(if_parts[1], _JINJA_ELSE_SEP_RE)
        if len(else_parts) != 2:
            raise TemplateCompileError(f"invalid inline conditional expression '{s}'")
        cond_fields = _parse_jinja_or_condition(else_parts[0].strip())
        then_node = _parse_jinja_expr(then_raw)
        else_node = _parse_jinja_expr(else_parts[1].strip())
        if (
            len(cond_fields) == 1
            and then_node == {"kind": "field_ref", "field": cond_fields[0]}
        ):
            if else_node.get("kind") == "coalesce":
                return {"kind": "coalesce", "choices": [then_node, *else_node["choices"]]}
            return {"kind": "coalesce", "choices": [then_node, else_node]}
        return _build_jinja_if_node(cond_fields, then_node, else_node)
    if len(if_parts) > 2:
        raise TemplateCompileError(f"nested inline conditional unsupported: '{s}'")

    # 2) Fallback `or` chain: `fields['date_elapsed'] or fields['date_added']`
    or_parts = _split_outside_quotes(s, _JINJA_OR_SEP_RE)
    if len(or_parts) > 1:
        choices: list[dict[str, Any]] = []
        for part in or_parts:
            p = part.strip()
            if not p:
                raise TemplateCompileError(f"empty operand in 'or' expression '{s}'")
            choices.append(_parse_jinja_expr(p))
        return {"kind": "coalesce", "choices": choices}

    # 3) Bounded string concatenation: `fields['subject'] + ' ' + fields['tags']`
    plus_parts = _split_outside_quotes(s, _JINJA_PLUS_SEP_RE)
    if len(plus_parts) > 1:
        atoms: list[dict[str, Any]] = []
        for part in plus_parts:
            p = part.strip()
            if not p:
                raise TemplateCompileError(f"empty operand in '+' expression '{s}'")
            atoms.append(_parse_jinja_atom(p))
        return _collapse(atoms)

    return _parse_jinja_atom(s)


def _parse_jinja_atom(inner: str) -> dict[str, Any]:
    segments = _split_outside_quotes(inner, _JINJA_PIPE_SEP_RE)
    base = segments[0].strip()
    if _contains_forbidden(base):
        raise TemplateCompileError(f"unsafe template expression '{base}'")
    if base and base[0] in ("'", '"'):
        lit_val, tail = _take_quoted(base)
        if tail.strip():
            raise TemplateCompileError(f"unexpected trailing characters in string literal '{base}'")
        expr: dict[str, Any] = {"kind": "literal", "value": lit_val}
    else:
        expr = {"kind": "field_ref", "field": _parse_jinja_field(base)}
    for raw_flt in segments[1:]:
        flt = raw_flt.strip()
        if flt in ("trim", "strip"):
            fobj: dict[str, Any] = {"op": "trim"}
        elif flt == "lower":
            fobj = {"op": "lower"}
        elif flt == "upper":
            fobj = {"op": "upper"}
        elif flt.startswith("replace(") and flt.endswith(")"):
            src, dst = _parse_two_quoted_args(flt[8:-1])
            fobj = {"op": "replace", "from": src, "to": dst}
        else:
            raise TemplateCompileError(f"unsupported template filter '{flt}'")
        expr = {"kind": "filter", "expr": expr, "filter": fobj}
    return expr


def _parse_jinja_field(raw: str) -> str:
    s = raw.strip()
    m_bracket = _JINJA_BRACKET_FIELD_RE.match(s)
    if m_bracket:
        ident = m_bracket.group(2)
    elif s.startswith("fields."):
        ident = s[7:].strip()
    else:
        ident = s
    if not FIELD_NAME_RE.match(ident):
        raise TemplateCompileError(f"invalid template field reference '{raw}'")
    return ident


def _parse_two_quoted_args(args: str) -> tuple[str, str]:
    first, rest = _take_quoted(args.strip())
    rest = rest.strip()
    if not rest.startswith(","):
        raise TemplateCompileError("replace filter requires two arguments")
    second, tail = _take_quoted(rest[1:].strip())
    if tail.strip():
        raise TemplateCompileError("unexpected trailing replace arguments")
    return first, second


def _take_quoted(text: str) -> tuple[str, str]:
    if not text or text[0] not in ("'", '"'):
        raise TemplateCompileError("expected quoted string literal")
    quote = text[0]
    out: list[str] = []
    escaped = False
    for idx in range(1, len(text)):
        ch = text[idx]
        if escaped:
            out.append(ch)
            escaped = False
        elif ch == "\\":
            escaped = True
        elif ch == quote:
            return "".join(out), text[idx + 1 :]
        else:
            out.append(ch)
    raise TemplateCompileError("unterminated quoted string literal")


# ---------------------------------------------------------------------------
# 2) Cardigann Go `text/template` -> SafeTemplateExpr compiler
# ---------------------------------------------------------------------------


def _norm_field_name(raw: str) -> str:
    cleaned = re.sub(r"[^a-z0-9_]", "_", raw.strip().lower())
    if not cleaned:
        return "_field"
    if not (cleaned[0].islower() or cleaned[0] == "_"):
        cleaned = "_" + cleaned
    return cleaned[:48]


def _extract_result_refs(expr: str) -> list[str]:
    return [_norm_field_name(m) for m in re.findall(r"\.Result\.([A-Za-z0-9_]+)", expr)]


def _stringify_config_value(val: Any) -> str:
    if val is None:
        return ""
    if isinstance(val, list):
        return ",".join(str(x) for x in val if x is not None)
    return str(val)


def _eval_static_config_cond(
    cond: str,
    config_defaults: dict[str, Any],
) -> bool | None:
    """Evaluates pure `.Config.*` boolean conditions when no `.Result.*` is involved."""
    if ".Result." in cond or ".Query." in cond or ".Keywords" in cond:
        return None
    m = re.fullmatch(r"\.Config\.([A-Za-z0-9_]+)", cond.strip())
    if m:
        key = m.group(1)
        if is_credential_param_name(key):
            return False
        return bool(config_defaults.get(key, False))
    m_not = re.fullmatch(r"not\s+\.Config\.([A-Za-z0-9_]+)", cond.strip())
    if m_not:
        key = m_not.group(1)
        if is_credential_param_name(key):
            return True
        return not bool(config_defaults.get(key, False))
    return None


def _sanitize_go_literal(value: str, max_bytes: int = 256) -> str:
    """Replaces control characters (including tabs) and truncates safely to `<= max_bytes` UTF-8 bytes."""
    cleaned = "".join(" " if (ord(ch) < 32 or ord(ch) == 127) else ch for ch in value)
    encoded = cleaned.encode("utf-8")
    if len(encoded) <= max_bytes:
        return cleaned
    return encoded[:max_bytes].decode("utf-8", errors="ignore")


def _build_go_if_parts(
    cond: str,
    then_parts: list[dict[str, Any]],
    else_parts: list[dict[str, Any]] | None,
    cfg: dict[str, Any],
    gaps: list[str] | None,
) -> list[dict[str, Any]]:
    static_val = _eval_static_config_cond(cond, cfg)
    if static_val is not None:
        if gaps is not None:
            gaps.append("go_template_config_branch")
        return list(then_parts) if static_val else list(else_parts or [])

    refs = _extract_result_refs(cond)
    is_simple_ref = bool(re.fullmatch(r"\(?\.Result\.[A-Za-z0-9_]+\)?", cond))
    if not is_simple_ref and gaps is not None:
        gaps.append("go_template_complex_condition")

    if refs:
        # For `not .Result.x`, swap branches
        is_negated = cond.startswith("not ") or ("(eq .Result." in cond and '""' in cond)
        if is_negated:
            actual_then = _collapse(else_parts) if else_parts else {"kind": "literal", "value": ""}
            actual_else = _collapse(then_parts)
        else:
            actual_then = _collapse(then_parts)
            actual_else = _collapse(else_parts) if else_parts else None
        return [
            {
                "kind": "if_non_empty",
                "field": refs[0],
                "then_branch": actual_then,
                "else_branch": actual_else,
            }
        ]
    # No .Result ref (e.g. .Query.* / .Config complex expr): pick non-empty branch
    return list(then_parts) if then_parts else list(else_parts or [])


def compile_go_template(
    raw: str,
    *,
    config_defaults: dict[str, Any] | None = None,
    gaps: list[str] | None = None,
    redacted_counter: list[int] | None = None,
) -> dict[str, Any]:
    """Compiles a Cardigann Go `text/template` string into a bounded `SafeTemplateExpr` AST.

    - Strips `{{ .Config.sitelink }}` prefixes (LanDrive resolves relative paths against `base_origin`).
    - Strips credential query interpolations (e.g. `&passkey={{ .Config.passkey }}`) and increments `redacted_counter`.
    - Resolves `.Config.<key>` non-credential defaults from `config_defaults` (including `multi-select` lists).
    - Converts `.Result.<field>`, `{{ if .Result.x }}...{{ else }}...{{ end }}`, and `{{ or .Result.a .Result.b }}`
      into `SafeTemplateExpr` (`field_ref`, `if_non_empty`, `coalesce`, `concat`, `literal`).
    - Records any complex Go template constructs (e.g. `eq`, `and`, `re_replace` inside template) into `gaps`
      while producing a safe bounded AST that preserves core field extraction.
    """
    cfg = config_defaults or {}
    text = raw.replace("\r\n", " ").replace("\n", " ")

    # Strip credential query interpolations first (hard rule: zero credential interpolation)
    def _strip_cred_query(m: re.Match[str]) -> str:
        if redacted_counter is not None:
            redacted_counter[0] += 1
        return "?" if m.group(0).startswith("?") else ""

    text = _GO_CRED_QUERY_RE.sub(_strip_cred_query, text)
    if text.endswith("?"):
        text = text[:-1]
    text = text.replace("?&", "?")

    # Strip leading {{ .Config.sitelink }}
    text = _GO_SITELINK_PREFIX_RE.sub("", text)
    # Also strip any remaining inline {{ .Config.sitelink }}
    text = re.sub(r"\{\{\s*\.Config\.sitelink\s*\}\}", "", text)

    # Strip any direct credential config interpolation like {{ .Config.passkey }}
    def _strip_cred_tag(m: re.Match[str]) -> str:
        key = m.group(1)
        if is_credential_param_name(key):
            if redacted_counter is not None:
                redacted_counter[0] += 1
            return ""
        return m.group(0)

    text = re.sub(r"\{\{\s*\.Config\.([A-Za-z0-9_]+)\s*\}\}", _strip_cred_tag, text)

    if "{{" not in text:
        clean = _sanitize_go_literal(text)
        if contains_credential_literal(text) or contains_credential_literal(clean):
            if redacted_counter is not None:
                redacted_counter[0] += 1
            clean = ""
        ast = {"kind": "literal", "value": clean}
        validate_template_ast(ast)
        return ast

    tokens = _tokenize_go_template(text)
    parts, _ = _parse_go_tokens(tokens, 0, cfg, gaps, redacted_counter, stop_on_else_end=False)
    ast = _collapse(parts)
    ast = _bound_ast_if_needed(ast, gaps)
    try:
        validate_template_ast(ast)
    except ValidationError:
        # Fallback to coalesce of all referenced Result fields if AST hit depth/node or literal bounds
        refs = list(dict.fromkeys(_extract_result_refs(text)))
        if gaps is not None:
            gaps.append("go_template_simplified_for_ast_bounds")
        if len(refs) == 1:
            ast = {"kind": "field_ref", "field": refs[0]}
        elif refs:
            ast = {"kind": "coalesce", "choices": [{"kind": "field_ref", "field": r} for r in refs[:8]]}
        else:
            ast = {"kind": "literal", "value": ""}
        validate_template_ast(ast)
    return ast


def _tokenize_go_template(text: str) -> list[tuple[str, str]]:
    """Splits text into ('lit', s) and ('tag', inner) tokens."""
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
        # Trim Go template whitespace trim markers `{{-` / `-}}`
        if inner.startswith("-"):
            inner = inner[1:].strip()
        if inner.endswith("-"):
            inner = inner[:-1].strip()
        out.append(("tag", inner))
        pos = end + 2
    return out


def _parse_go_tokens(
    tokens: list[tuple[str, str]],
    idx: int,
    cfg: dict[str, Any],
    gaps: list[str] | None,
    redacted_counter: list[int] | None,
    *,
    stop_on_else_end: bool,
) -> tuple[list[dict[str, Any]], int]:
    parts: list[dict[str, Any]] = []
    while idx < len(tokens):
        kind, val = tokens[idx]
        if kind == "lit":
            clean_lit = _sanitize_go_literal(val)
            if contains_credential_literal(val) or contains_credential_literal(clean_lit):
                if redacted_counter is not None:
                    redacted_counter[0] += 1
            else:
                parts.append({"kind": "literal", "value": clean_lit})
            idx += 1
            continue

        # Tag token
        if val in ("else", "end") or _GO_ELSE_IF_RE.match(val):
            if stop_on_else_end:
                return parts, idx
            idx += 1
            continue

        if val.startswith("if "):
            branches: list[tuple[str, list[dict[str, Any]]]] = []
            cond = val[3:].strip()
            then_parts, idx = _parse_go_tokens(
                tokens, idx + 1, cfg, gaps, redacted_counter, stop_on_else_end=True
            )
            branches.append((cond, then_parts))
            while idx < len(tokens) and tokens[idx][0] == "tag":
                m_elif = _GO_ELSE_IF_RE.match(tokens[idx][1])
                if not m_elif:
                    break
                elif_cond = m_elif.group(1).strip()
                elif_parts, idx = _parse_go_tokens(
                    tokens, idx + 1, cfg, gaps, redacted_counter, stop_on_else_end=True
                )
                branches.append((elif_cond, elif_parts))
            else_parts: list[dict[str, Any]] | None = None
            if idx < len(tokens) and tokens[idx] == ("tag", "else"):
                else_parts, idx = _parse_go_tokens(
                    tokens, idx + 1, cfg, gaps, redacted_counter, stop_on_else_end=True
                )
            if idx < len(tokens) and tokens[idx] == ("tag", "end"):
                idx += 1

            acc: list[dict[str, Any]] | None = else_parts
            for b_cond, b_then in reversed(branches):
                acc = _build_go_if_parts(b_cond, b_then, acc, cfg, gaps)
            if acc:
                parts.extend(acc)
            continue

        if val.startswith("range "):
            # Skip loop block body safely (non-Turing-complete SafeTemplateExpr forbids loops)
            if gaps is not None:
                gaps.append("go_template_range_loop")
            _, idx = _parse_go_tokens(tokens, idx + 1, cfg, gaps, redacted_counter, stop_on_else_end=True)
            if idx < len(tokens) and tokens[idx] == ("tag", "end"):
                idx += 1
            continue

        # Expression tag
        expr_node = _compile_go_expr_tag(val, cfg, gaps, redacted_counter)
        if expr_node is not None:
            parts.append(expr_node)
        idx += 1

    return parts, idx


def _compile_go_expr_tag(
    inner: str,
    cfg: dict[str, Any],
    gaps: list[str] | None,
    redacted_counter: list[int] | None,
) -> dict[str, Any] | None:
    if _contains_forbidden(inner):
        if gaps is not None:
            gaps.append("go_template_forbidden_token_stripped")
        return None

    # Direct .Result.<field>
    m_res = re.fullmatch(r"\.Result\.([A-Za-z0-9_]+)", inner)
    if m_res:
        return {"kind": "field_ref", "field": _norm_field_name(m_res.group(1))}

    # Direct .Config.<key>
    m_cfg = re.fullmatch(r"\.Config\.([A-Za-z0-9_]+)", inner)
    if m_cfg:
        key = m_cfg.group(1)
        if is_credential_param_name(key):
            if redacted_counter is not None:
                redacted_counter[0] += 1
            return None
        val = _stringify_config_value(cfg.get(key, ""))
        clean_val = _sanitize_go_literal(val)
        if contains_credential_literal(val) or contains_credential_literal(clean_val):
            return None
        return {"kind": "literal", "value": clean_val}

    # `or .Result.a .Result.b ...` -> SafeTemplateExpr::Coalesce
    if inner.startswith("or "):
        refs = _extract_result_refs(inner)
        if refs:
            return {"kind": "coalesce", "choices": [{"kind": "field_ref", "field": r} for r in refs[:8]]}

    # `re_replace .Result.x "a" "b"` or `replace ...`
    if inner.startswith(("re_replace ", "replace ")):
        if gaps is not None:
            gaps.append("go_template_inline_function")
        refs = _extract_result_refs(inner)
        if refs:
            return {"kind": "field_ref", "field": refs[0]}
        return None

    # `.Keywords` / `.Query.*`
    if inner in (".Keywords", ".Query.Keywords"):
        return {"kind": "literal", "value": "{keyword}"}
    if inner.startswith(".Query."):
        if gaps is not None:
            gaps.append("go_template_query_var")
        return None

    # Any other expression containing `.Result.*`
    refs = _extract_result_refs(inner)
    if refs:
        if gaps is not None:
            gaps.append("go_template_expression_simplified")
        if len(refs) == 1:
            return {"kind": "field_ref", "field": refs[0]}
        return {"kind": "coalesce", "choices": [{"kind": "field_ref", "field": r} for r in refs[:8]]}

    # Quoted literal inside {{ "..." }}
    if (inner.startswith('"') and inner.endswith('"')) or (inner.startswith("'") and inner.endswith("'")):
        lit = inner[1:-1]
        clean_lit = _sanitize_go_literal(lit)
        if not contains_credential_literal(lit) and not contains_credential_literal(clean_lit):
            return {"kind": "literal", "value": clean_lit}
    return None


def _ast_stats(node: dict[str, Any], depth: int = 0) -> tuple[int, int]:
    """Returns (node_count, max_depth)."""
    kind = node.get("kind")
    count = 1
    max_d = depth
    if kind == "concat":
        for p in node.get("parts", []):
            c, d = _ast_stats(p, depth + 1)
            count += c
            max_d = max(max_d, d)
    elif kind == "coalesce":
        for p in node.get("choices", []):
            c, d = _ast_stats(p, depth + 1)
            count += c
            max_d = max(max_d, d)
    elif kind == "if_non_empty":
        c, d = _ast_stats(node["then_branch"], depth + 1)
        count += c
        max_d = max(max_d, d)
        if node.get("else_branch") is not None:
            c2, d2 = _ast_stats(node["else_branch"], depth + 1)
            count += c2
            max_d = max(max_d, d2)
    elif kind == "filter":
        c, d = _ast_stats(node["expr"], depth + 1)
        count += c
        max_d = max(max_d, d)
    return count, max_d


def _bound_ast_if_needed(ast: dict[str, Any], gaps: list[str] | None) -> dict[str, Any]:
    count, max_d = _ast_stats(ast)
    if count <= MAX_TEMPLATE_NODES and max_d <= MAX_TEMPLATE_DEPTH:
        return ast
    if gaps is not None:
        gaps.append("template_ast_exceeded_bounds_simplified")
    # Collect unique field_refs in order
    refs: list[str] = []

    def _collect(n: dict[str, Any]) -> None:
        k = n.get("kind")
        if k == "field_ref":
            f = n["field"]
            if f not in refs:
                refs.append(f)
        elif k == "concat":
            for p in n.get("parts", []):
                _collect(p)
        elif k == "coalesce":
            for p in n.get("choices", []):
                _collect(p)
        elif k == "if_non_empty":
            if n["field"] not in refs:
                refs.append(n["field"])
            _collect(n["then_branch"])
            if n.get("else_branch") is not None:
                _collect(n["else_branch"])
        elif k == "filter":
            _collect(n["expr"])

    _collect(ast)
    if not refs:
        return {"kind": "literal", "value": ""}
    if len(refs) == 1:
        return {"kind": "field_ref", "field": refs[0]}
    return {"kind": "coalesce", "choices": [{"kind": "field_ref", "field": r} for r in refs[:8]]}
