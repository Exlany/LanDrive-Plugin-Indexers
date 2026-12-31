"""Read-only checks across schema-validated declarative rules and their plugin."""

from __future__ import annotations

import re
from typing import Any

from landrive_pt_sites.models import MAX_SITE_MIRROR_DOMAINS, ValidationError
from landrive_pt_sites.sync import derive_egress_allowlist


def _check_selector(selector: str, location: str) -> None:
    """Check the common structure of CSS, feed and JSON path selectors in one scan."""
    if not isinstance(selector, str) or not selector.strip():
        raise ValidationError(f"{location}: empty selector")
    stack: list[str] = []
    quote = ""
    escaped = False
    tokens: list[str] = []
    for ch in selector:
        if escaped:
            escaped = False
        elif ch == "\\":
            escaped = True
            tokens.append("x")
        elif quote:
            if ch == quote:
                quote = ""
        elif ch in "'\"":
            quote = ch
            tokens.append("x")
        else:
            if ch in "([":
                stack.append(")" if ch == "(" else "]")
            elif ch in ")]" and (not stack or stack.pop() != ch):
                raise ValidationError(f"{location}: mismatched selector delimiters")
            tokens.append(ch)
    # Ignore punctuation in quoted attribute values and escaped text.
    shape = "".join(tokens).strip()
    if (
        stack or quote or escaped
        or not any(ch.isalnum() or ch in "_*$@" for ch in shape)
        or re.search(
            r"[{}]|(?:^|[,>+~])\s*(?:[,>+~]|$|\))|\(\s*[,)]|\[\s*[\]=]|=\s*\]|[.:#]$",
            shape,
        )
    ):
        raise ValidationError(f"{location}: broken selector")


def _audit_selectors(site: dict[str, Any], index: int) -> None:
    torrents = site.get("torrents", {})
    _check_selector(torrents.get("list_selector", ""), f"site[{index}].torrents.list_selector")
    title = torrents.get("fields", {}).get("title", {})
    template = title.get("template") or {}
    if template.get("kind") == "literal" and not template["value"].strip():
        raise ValidationError(f"site[{index}]: empty torrent title template")
    if not any(title.get(key) for key in ("selector", "selectors", "template", "case_map")):
        raise ValidationError(f"site[{index}]: missing torrent title source")
    for section in ("torrents", "rss"):
        fields = (site.get(section) or {}).get("fields", {})
        for position, (name, field) in enumerate(fields.items()):
            label = "title" if name == "title" else f"fields[{position}]"
            location = f"site[{index}].{section}.{label}"
            for key in ("selector", "remove"):
                if key in field:
                    _check_selector(field[key], f"{location}.{key}")
            if "selectors" in field:
                if not field["selectors"]:
                    raise ValidationError(f"{location}: empty selectors list")
                for selector in field["selectors"]:
                    _check_selector(selector, location)
            if "attribute" in field and not (field["attribute"] or "").strip():
                raise ValidationError(f"{location}: empty attribute")
            # Without an explicit value source the cases match elements in the row.
            if not {"selector", "selectors", "template"} & field.keys():
                for selector in field.get("case_map", {}):
                    _check_selector(selector, f"{location}.case_map")


def audit_rules(
    sites: list[dict[str, Any]],
    plugin_manifest: dict[str, Any],
    *,
    opaque_site_count: int = 0,
    allow_test_invalid: bool = False,
) -> None:
    """Audit a validated public catalog and, when unlocked, its sealed sites together."""
    if plugin_manifest["plugin_id"] != "org.exlany.pt-sites-pack" or plugin_manifest["runtime"] != {
        "kind": "declarative-pack",
        "engine": "media-rule-engine@1",
        "pack_kind": "pt-resource-pack@1",
        "entry": "pack/site-pack.v1.json",
    }:
        raise ValidationError("expected the v1 declarative site pack runtime")
    seen: set[str] = set()
    for index, site in enumerate(sites):
        # A change of separator must not disguise the same identifier in another pack.
        key = re.sub(r"[-._]", "", site["id"].casefold())
        if key in seen:
            raise ValidationError(f"site[{index}]: colliding site id")
        seen.add(key)
        _audit_selectors(site, index)

    expected = derive_egress_allowlist(sites, allow_test_invalid=allow_test_invalid)
    actual = plugin_manifest["egress_allowlist"]
    if opaque_site_count:
        # A keyless check cannot authenticate or enumerate private destinations.
        if len(actual) - len(expected) > opaque_site_count * (1 + MAX_SITE_MIRROR_DOMAINS):
            raise ValidationError("egress_allowlist exceeds the sealed domain budget")
        if actual != sorted(actual, key=lambda entry: entry["domain"]):
            raise ValidationError("egress_allowlist must be sorted")
        public = {entry["domain"] for entry in expected}
        actual = [entry for entry in actual if entry["domain"] in public]
    if actual != expected:
        raise ValidationError("egress_allowlist does not match the primary and mirror domains")
