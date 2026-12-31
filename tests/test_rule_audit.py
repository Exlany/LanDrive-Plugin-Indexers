"""Offline catalog mutations with a fresh digest so each fault reaches the auditor."""

import hashlib
import json
from pathlib import Path
import socket

import pytest

from landrive_pt_sites.artifacts import parse_json_object
from landrive_pt_sites.cli import main
from landrive_pt_sites.models import MAX_SITE_PACK_BYTES, ValidationError
from landrive_pt_sites.security import is_linear_safe_regex, scan_repository_redlines

ROOT = Path(__file__).resolve().parents[1]


def test_audit_bundled_pack_offline(monkeypatch, capsys):
    def no_network(*args, **kwargs):
        pytest.fail("the static audit must stay offline")

    monkeypatch.setattr(socket, "getaddrinfo", no_network)
    monkeypatch.setattr(socket, "create_connection", no_network)
    pack = ROOT / "plugins/pt-sites-pack/pack"
    assert main(["validate", "--pack-dir", str(pack), "--audit-rules"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["site_count"] == len(json.loads((pack / "site-pack.v1.json").read_bytes())["sites"])
    assert report["rule_audit"] == ("public-only" if report.get("sealed_pack", {}).get("site_count") else "exact")


def _site(site_id="sample-site"):
    return {
        "id": site_id,
        "name": "Sample",
        "domain": "sample.example.org",
        "ext_domains": ["mirror.example.org"],
        "torrents": {
            "list_selector": 'table:has(a[href*="cats[]="]) > tr',
            "fields": {
                "title": {"selector": r"a.title\,one, a[data-label='[']"},
                "description": {},
                "size": {"selectors": ["files[0].size", "td.size"]},
            },
        },
        "rss": {"fields": {"link": {"selector": "link"}}},
    }


def _run(tmp_path, sites, *, edit_plugin=None, edit_manifest=None):
    pack = tmp_path / "pack"
    pack.mkdir(exist_ok=True)
    catalog = json.dumps({"schema_version": 1, "sites": sites}).encode()
    manifest = {
        "schema_version": 1,
        "pack_revision": "sample",
        "site_count": len(sites),
        "min_engine_version": "0.1.0",
        "catalog_sha256": hashlib.sha256(catalog).hexdigest(),
        **(edit_manifest or {}),
    }
    plugin = json.loads((ROOT / "plugins/pt-sites-pack/landrive.plugin.json").read_bytes())
    plugin["egress_allowlist"] = [
        {"domain": domain, "port": 443, "purpose": "search_and_fetch"}
        for domain in ("mirror.example.org", "sample.example.org")
    ]
    if edit_plugin:
        edit_plugin(plugin)
    (tmp_path / "landrive.plugin.json").write_bytes(json.dumps(plugin).encode())
    (pack / "site-pack.v1.json").write_bytes(catalog)
    (pack / "site-pack.manifest.json").write_bytes(json.dumps(manifest).encode())
    return main(["validate", "--pack-dir", str(pack), "--audit-rules"])


def test_audit_is_read_only_and_accepts_quoted_delimiters_and_default_fields(tmp_path, capsys):
    assert _run(tmp_path, [_site()]) == 0
    assert json.loads(capsys.readouterr().out)["rule_audit"] == "exact"
    manifest = tmp_path / "landrive.plugin.json"
    manifest.unlink()
    cmd = ["validate", "--pack-dir", str(tmp_path / "pack"), "--audit-rules"]
    assert main(cmd) == 1
    assert "requires a sibling" in capsys.readouterr().err
    assert not manifest.exists()
    with (tmp_path / "pack/site-pack.v1.json").open("wb") as file:
        file.truncate(MAX_SITE_PACK_BYTES + 1)
    assert main(cmd) == 1
    assert "exceeds" in capsys.readouterr().err


@pytest.mark.parametrize("other", ["sample-site", "sample.site", "sample_site", "samplesite", "samplesite\n"])
def test_duplicate_and_colliding_ids(tmp_path, other, capsys):
    sites = sorted([_site(), _site(other)], key=lambda s: s["id"])
    assert _run(tmp_path, sites) == 1
    assert "site id" in capsys.readouterr().err


@pytest.mark.parametrize("spec", [
    {}, {"selector": ""}, {"selector": None}, {"selector": "  "},
    {"selectors": []}, {"selectors": ["a", " "]}, {"selector": "a:has([href)"},
    {"selector": "a[href='open]"}, {"selector": "a[]"}, {"selector": "a[href=]"},
    {"selector": "div > > a"}, {"selector": "a, "}, {"selector": "a\\"},
    {"selector": "a", "remove": "i:has()"}, {"selector": "a", "attribute": " "},
    {"case_map": {"img[": "yes"}}, {"selector": "{{unknown}}"},
    {"selector": "???"}, {"selector": "a:not(,span)"}, {"selector": "a[=value]"},
    {"selector": "a:has(>)"}, {"template": {"kind": "literal", "value": "  "}},
])
def test_missing_or_broken_field_sources(tmp_path, spec, capsys):
    site = _site()
    site["torrents"]["fields"]["title"] = spec
    assert _run(tmp_path, [site]) == 1
    assert "title" in capsys.readouterr().err


def test_list_and_feed_fields_are_checked_too(tmp_path):
    site = _site()
    site["torrents"]["list_selector"] = "table >"
    assert _run(tmp_path, [site]) == 1
    site = _site()
    site["rss"]["fields"]["link"]["selector"] = "["
    assert _run(tmp_path, [site]) == 1


@pytest.mark.parametrize("pattern", [
    " ", "(a+)+$", "(a?)*", "((a|aa))+$", "(a|[ab])+", r"(\w|x)*",
    ".*.*x", "a+a+$", "a{,500}", "[[a]]", "(", r"(text)\1", "(?i:a|Aa)+",
])
def test_regex_analysis_never_searches_untrusted_input(tmp_path, pattern, capsys):
    assert not is_linear_safe_regex(pattern)[0]
    site = _site()
    site["rss"]["fields"]["link"]["filters"] = [{"name": "re_search", "pattern": pattern}]
    assert _run(tmp_path, [site]) == 1
    assert "regex" in capsys.readouterr().err


def test_capture_group_bounds(tmp_path):
    site = _site()
    flt = {"name": "re_search", "pattern": r"(\d{2}:\d{2}.+?\d{1,2})", "group": 1}
    site["torrents"]["fields"]["title"]["filters"] = [flt]
    assert _run(tmp_path, [site]) == 0
    flt["group"] = 2
    assert _run(tmp_path, [site]) == 1


@pytest.mark.parametrize("edit", [
    lambda p: p.update(manifest_version=True),
    lambda p: p.update(manifest_version=1.0),
    lambda p: p.update(plugin_id="org.example.other"),
    lambda p: p["runtime"].update(entry="pack/other.json"),
    lambda p: p["runtime"].update(engine="unknown"),
    lambda p: p["resources"].update(max_pack_bytes=1),
    lambda p: p["egress_allowlist"].reverse(),
    lambda p: p["egress_allowlist"].pop(0),
    lambda p: p["egress_allowlist"].append(dict(p["egress_allowlist"][0], domain="unused.example.org")),
    lambda p: p["egress_allowlist"][0].update(port=443.0),
    lambda p: p["egress_allowlist"][0].update(purpose="other"),
    lambda p: p["egress_allowlist"][0].update(extra=True),
])
def test_exact_plugin_contract_and_egress(tmp_path, edit):
    assert _run(tmp_path, [_site()], edit_plugin=edit) == 1


@pytest.mark.parametrize("values", [
    {"schema_version": 1.0}, {"site_count": 1.0}, {"catalog_sha256": None}, {"pack_revision": True}
])
def test_pack_manifest_types(tmp_path, values):
    assert _run(tmp_path, [_site()], edit_manifest=values) == 1


@pytest.mark.parametrize("data", [
    b'{"site":{"id":"first","id":"second"}}', b'{"count":NaN}', b"[]", b"\xff", b"[" * 2000,
])
def test_ambiguous_json_is_rejected(data):
    with pytest.raises(ValidationError):
        parse_json_object(data)


def test_history_gate_fails_closed_without_a_readable_repository(tmp_path):
    assert scan_repository_redlines(tmp_path, check_git_commits=True) == ["git_history:missing"]
    (tmp_path / ".git").mkdir()
    assert scan_repository_redlines(tmp_path, check_git_commits=True) == ["git_history:unavailable"]
