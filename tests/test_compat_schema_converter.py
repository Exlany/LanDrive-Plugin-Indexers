"""Unit tests for compat-site-schema / external-site-json conversion (to SitePack v1 & Cardigann YAML)."""

from __future__ import annotations

import json
from pathlib import Path
import re

import jsonschema
import pytest

from landrive_pt_sites.cardigann import convert_cardigann_site
from landrive_pt_sites.compat_schema import (
    KNOWN_COMPAT_SCHEMAS,
    SKIP_REASON_REQUIRES_API_ADAPTER,
    convert_compat_site,
    convert_compat_to_cardigann,
    is_compat_site_doc,
)
from landrive_pt_sites.models import validate_site_definition
from landrive_pt_sites.security import safe_load_yaml, scan_output_redlines
from landrive_pt_sites.sync import export_compat_directory_to_cardigann, load_and_convert_directory

FIXTURES = Path(__file__).resolve().parent / "fixtures"
JACKETT_SCHEMA_PATH = FIXTURES / "jackett" / "schema.json"


def _load_jackett_validator() -> jsonschema.Draft201909Validator:
    schema = json.loads(JACKETT_SCHEMA_PATH.read_text(encoding="utf-8"))
    return jsonschema.Draft201909Validator(schema)


def _assert_jackett_schema_valid(doc: dict, *, context: str = "") -> None:
    validator = _load_jackett_validator()
    errors = sorted(validator.iter_errors(doc), key=lambda e: list(e.path))
    formatted = "\n".join(f"  {list(e.path)}: {e.message}" for e in errors)
    assert errors == [], f"Jackett schema.json validation failed ({context}):\n{formatted}"


def test_compat_schema_public_samples_cover_full_structure_and_validate() -> None:
    results = load_and_convert_directory(
        FIXTURES,
        format_hint="auto",
        allow_test_invalid=True,
    )
    by_id = {r.site_id: r for r in results}
    assert set(by_id.keys()) == {
        "synthetic-nexusphp",
        "synthetic-field-cat",
        "synthetic-rss-public",
        "synthetic-mtorrent-api",
    }

    nexus = by_id["synthetic-nexusphp"]
    assert nexus.status == "ok_adapted"
    assert nexus.source_format == "compat-site-schema"
    assert nexus.site is not None
    validate_site_definition(nexus.site, allow_test_invalid=True)

    # `url` differing from `domain` is normalized as mirror domain
    assert nexus.site["domain"] == "https://nexus.example.invalid/"
    assert nexus.site["ext_domains"] == ["www.nexus.example.invalid", "mirror.example.invalid"]
    assert nexus.site["category"]["param"] == "cat[]"
    assert nexus.site["rate_limit"] == {
        "interval_secs": 60,
        "max_requests": 12,
        "min_delay_secs": 3,
        "timeout_secs": 15,
    }
    assert nexus.site["browse"] == {"path": "torrents.php?page={page}", "start": 0}
    assert nexus.site["search"]["params"]["search_area"] == "4"
    assert nexus.site["search"]["result_media_type"] is None

    # All 20 structural fields preserved; negative `contents: -1` adapted safely with gap
    fields = nexus.site["torrents"]["fields"]
    for expected_field in (
        "id",
        "title",
        "title_default",
        "title_optional",
        "description",
        "details",
        "download",
        "imdbid",
        "size",
        "seeders",
        "leechers",
        "grabs",
        "date_added",
        "date_elapsed",
        "downloadvolumefactor",
        "uploadvolumefactor",
        "freedate",
        "labels",
        "hit_and_run",
        "category",
    ):
        assert expected_field in fields
    assert fields["description"]["contents"] is None
    assert fields["description"]["remove"] == "a, img, b"
    assert fields["downloadvolumefactor"]["case_map"] == {
        "*": "1",
        "img.pro_50pctdown": "0.5",
        "img.pro_free": "0",
    }
    assert fields["uploadvolumefactor"]["case_map"] == {"*": "1", "img.pro_2up": "2"}
    assert fields["title"]["template"]["kind"] == "concat"
    assert fields["details"]["filters"] == [{"name": "append_left", "prefix": "/"}]
    assert fields["seeders"]["filters"] == [{"name": "split", "separator": "/", "index": 0}]
    assert fields["category"]["filters"] == [{"name": "query_string", "key": "cat"}]
    assert fields["date_added"]["filters"] == [{"name": "date_parse"}]
    assert fields["title_default"]["filters"] == [{"name": "strip"}]
    assert fields["title_optional"]["filters"] == [{"name": "replace", "from": ".", "to": " "}]
    assert "field_negative_contents_index_missing_in_engine_v1" in nexus.engine_gaps
    assert "subtitles_section_missing_in_engine_v1" in nexus.engine_gaps

    field_cat = by_id["synthetic-field-cat"]
    assert field_cat.status == "ok_full"
    assert field_cat.site is not None
    assert field_cat.site["category"]["field"] == "search_field"
    assert field_cat.site["category"]["delimiter"] == " cat:"
    assert field_cat.site["search"]["imdbid_format"] == "imdb{imdbid_num}"

    # `url`-only site and top-level boolean `result_media_type: true`
    rss = by_id["synthetic-rss-public"]
    assert rss.status == "ok_full"
    assert rss.protocol == "rss_feed"
    assert rss.site is not None
    assert rss.site["domain"] == "https://rss.example.invalid/"
    assert rss.site["search"]["result_media_type"] == "requested"
    assert rss.site["rss"]["feed_path"] == "rss/magnets.xml"

    mt = by_id["synthetic-mtorrent-api"]
    assert mt.status == "ok_adapted"
    assert mt.protocol == "rest_api_key_v1"
    assert "compat_specialized_adapter_mtorrent" in mt.engine_gaps


@pytest.mark.parametrize(
    ("parser_name", "expected_protocol"),
    [
        ("TNodeSpider", "csrf_session_v1"),
        ("TorrentLeech", "csrf_session_v1"),
        ("mTorrent", "rest_api_key_v1"),
        ("Yema", "rest_api_key_v1"),
        ("Haidan", "declarative_html"),
        ("HDDolby", "rest_api_key_v1"),
        ("HDArea", "rest_api_key_v1"),
        ("ColaPT", "rest_api_key_v1"),
        ("HDWing", "declarative_html"),
        ("RousiPro", "peer_go_v1"),
        ("SunnyPT", "rest_api_key_v1"),
        ("Piggo", "rest_token_v1"),
        ("Milkie", "open_json_v1"),
        ("FluxTorrent", "rest_api_key_v1"),
        ("StageAbove", "rest_token_v1"),
    ],
)
def test_all_fifteen_specialized_adapters_map_cleanly(parser_name: str, expected_protocol: str) -> None:
    raw = {
        "id": f"adapter-{parser_name.lower()}",
        "name": f"Adapter {parser_name}",
        "domain": f"https://{parser_name.lower()}.example.invalid/",
        "parser": parser_name,
        "torrents": {"list": {"selector": "table.torrents > tr"}} if expected_protocol == "declarative_html" else {},
    }
    res = convert_compat_site(raw, source_file=f"{parser_name}.json", allow_test_invalid=True)
    assert res.status == "ok_adapted"
    assert res.protocol == expected_protocol
    assert res.site is not None
    assert any(g.startswith("compat_specialized_adapter_") for g in res.engine_gaps)
    assert len(KNOWN_COMPAT_SCHEMAS) == 27


@pytest.mark.parametrize(
    ("input_proto", "canonical_proto"),
    [
        ("rest_api_key_v1", "rest_api_key_v1"),
        ("rest_apikey_v1", "rest_api_key_v1"),
        ("peer_go_v1", "peer_go_v1"),
        ("peergo_v1", "peer_go_v1"),
    ],
)
def test_compat_protocol_normalizes_legacy_aliases_to_rust_serde_wire_names(
    input_proto: str, canonical_proto: str
) -> None:
    raw = {
        "id": f"proto-{input_proto.replace('_', '-')}",
        "name": f"Proto {input_proto}",
        "domain": "https://proto.example.invalid/",
        "protocol": input_proto,
    }
    res = convert_compat_site(raw, source_file="proto.json", allow_test_invalid=True)
    assert res.status == "ok_full"
    assert res.protocol == canonical_proto
    assert res.site is not None
    assert res.site["protocol"] == canonical_proto
    validate_site_definition(res.site, allow_test_invalid=True)


def test_compat_schema_strips_runtime_credentials_and_preserves_zero_rate_limit() -> None:
    raw = {
        "id": "compat-zero-rl",
        "name": "Zero Rate Limit Site",
        "domain": "https://zero.example.invalid/",
        "cookie": "uid=1; pass=leakedsecret",
        "ua": "CustomBrowser/1.0",
        "apikey": "leaked-api-key-999",
        "token": "leaked-bearer-token-xyz",
        "rss": "https://zero.example.invalid/torrentrss.php?passkey=privatekey777",
        "proxy": True,
        "pri": 1,
        "rate_limit": {
            "interval_secs": 0,
            "max_requests": 0,
            "min_delay_secs": 0,
            "timeout_secs": 15,
        },
        "search": {
            "paths": [{"path": "torrents.php?passkey=secret999&incldead=1"}],
            "params": {"search": "{keyword}", "token": "leakedtoken"},
        },
        "subtitles": {
            "search": {
                "paths": [{"path": "subtitles.php?apikey=subsecret111"}],
                "params": {"passkey": "subpasskey222"},
            }
        },
        "torrents": {
            "list": {"selector": "table.torrents > tr"},
            "fields": {
                "raw": {"selector": "a", "index": -1},
                "title": {"text": "Important Release {{ fields.raw }}"},
            },
        },
    }
    assert is_compat_site_doc(raw)
    res = convert_compat_site(raw, source_file="zero.json", allow_test_invalid=True)
    assert res.status == "ok_adapted"
    assert res.redacted_count >= 9
    assert "field_negative_index_missing_in_engine_v1" in res.engine_gaps
    assert "subtitles_section_missing_in_engine_v1" in res.engine_gaps
    assert res.site is not None
    dumped = json.dumps(res.site)
    for secret in (
        "leakedsecret",
        "leaked-api-key-999",
        "leaked-bearer-token-xyz",
        "privatekey777",
        "secret999",
        "leakedtoken",
        "subsecret111",
        "subpasskey222",
    ):
        assert secret not in dumped
    assert res.site["rss"] is None
    assert res.site["rate_limit"] == {
        "interval_secs": 0,
        "max_requests": 0,
        "min_delay_secs": 0,
        "timeout_secs": 15,
    }


def test_compat_to_cardigann_yaml_export_and_roundtrip(tmp_path: Path) -> None:
    exported = export_compat_directory_to_cardigann(
        FIXTURES,
        tmp_path,
        allow_test_invalid=True,
    )
    by_id = {r.site_id: r for r in exported}
    assert len(by_id) == 4

    # Specialized non-declarative parser (`mTorrent`) must be cleanly skipped with structured skip_reason
    mt = by_id["synthetic-mtorrent-api"]
    assert mt.status == "skipped"
    assert mt.skip_reason == SKIP_REASON_REQUIRES_API_ADAPTER
    assert mt.yaml_text is None
    assert mt.cardigann_doc is None
    assert not (tmp_path / "synthetic-mtorrent-api.yml").exists()

    declarative_ids = ("synthetic-nexusphp", "synthetic-field-cat", "synthetic-rss-public")
    for sid in declarative_ids:
        res = by_id[sid]
        assert res.yaml_text is not None, f"{sid} failed export: {res.reason}"
        assert res.cardigann_doc is not None
        assert scan_output_redlines(res.yaml_text, parsed_obj=res.cardigann_doc) == []
        out_file = tmp_path / f"{sid}.yml"
        assert out_file.is_file()

        # Round-trip back through Cardigann parser & SitePack v1 validator!
        parsed_yaml = safe_load_yaml(out_file.read_text(encoding="utf-8"))
        rt = convert_cardigann_site(parsed_yaml, source_file=out_file.name, allow_test_invalid=True)
        assert rt.site is not None, f"{sid} failed Cardigann round-trip: {rt.reason}"
        validate_site_definition(rt.site, allow_test_invalid=True)

    nexus_doc = by_id["synthetic-nexusphp"].cardigann_doc
    assert nexus_doc is not None
    assert nexus_doc["links"] == ["https://nexus.example.invalid/"]
    assert nexus_doc["legacylinks"] == [
        "https://www.nexus.example.invalid/",
        "https://mirror.example.invalid/",
    ]
    assert nexus_doc["search"]["inputs"]["search"] == "{{ .Keywords }}"
    assert nexus_doc["search"]["inputs"]["page"] == "{{ .Query.Page }}"
    assert "cat[]" in nexus_doc["search"]["inputs"]["$raw"]
    assert "{{ .Result.title_optional }}" in nexus_doc["search"]["fields"]["title"]["text"]
    assert "date" in nexus_doc["search"]["fields"]

    # Every exported Cardigann YAML must validate with 0 errors against official Jackett schema.json
    for sid in declarative_ids:
        res = by_id[sid]
        assert res.yaml_text is not None
        parsed_yaml = safe_load_yaml(res.yaml_text)
        _assert_jackett_schema_valid(parsed_yaml, context=sid)


@pytest.mark.parametrize(
    "parser_name",
    [
        "TNodeSpider",
        "TorrentLeech",
        "mTorrent",
        "Yema",
        "Haidan",
        "HDDolby",
        "HDArea",
        "ColaPT",
        "HDWing",
        "RousiPro",
        "SunnyPT",
        "Piggo",
        "Milkie",
        "FluxTorrent",
        "StageAbove",
        "CustomApiSpider",
    ],
)
def test_compat_to_cardigann_skips_specialized_non_declarative_parsers_fail_closed(
    parser_name: str,
) -> None:
    raw = {
        "id": f"api-{parser_name.lower()}",
        "name": f"API {parser_name}",
        "domain": f"https://{parser_name.lower()}.example.invalid/",
        "parser": parser_name,
        "apikey": "leaked-api-key-123456",
    }
    res = convert_compat_to_cardigann(raw, source_file=f"{parser_name}.json", allow_test_invalid=True)
    assert res.status == "skipped"
    assert res.skip_reason == "requires_api_adapter"
    assert res.cardigann_doc is None
    assert res.yaml_text is None
    assert res.redacted_count >= 1
    assert res.to_dict()["skip_reason"] == "requires_api_adapter"

    # SSRF security rejection still takes precedence over specialized parser skip
    unsafe_raw = {
        "id": f"unsafe-{parser_name.lower()}",
        "name": f"Unsafe {parser_name}",
        "domain": "http://127.0.0.1:8080/",
        "parser": parser_name,
    }
    unsafe_res = convert_compat_to_cardigann(unsafe_raw, source_file=f"unsafe_{parser_name}.json")
    assert unsafe_res.status == "rejected_security"
    assert unsafe_res.skip_reason is None
    assert unsafe_res.yaml_text is None


def test_compat_schema_supports_date_elapsed_or_date_added_fallback_templates() -> None:
    raw = {
        "id": "compat-date-fallback",
        "name": "Compat Date Fallback Tracker",
        "domain": "https://datefallback.example.invalid/",
        "category": {"movie": [{"id": 401, "cat": "Movies"}]},
        "search": {"paths": [{"path": "torrents.php"}]},
        "torrents": {
            "list": {"selector": "table.torrents > tr"},
            "fields": {
                "title_default": {"selector": "a.title"},
                "title_optional": {"selector": "a.sub", "optional": True},
                "title": {
                    "text": "{% if fields['title_optional'] %}{{ fields['title_optional'] }}{% else %}{{ fields['title_default'] }}{% endif %}"
                },
                "download": {"selector": "a.dl", "attribute": "href"},
                "size": {"selector": "td.size"},
                "seeders": {"selector": "td.seed"},
                "category": {"selector": "td.cat"},
                "date_added": {"selector": "td.date > span", "attribute": "title"},
                "date_elapsed": {"selector": "td.date > span"},
                "date": {
                    "text": "{% if fields['date_elapsed'] or fields['date_added'] %}{{ fields['date_elapsed'] if fields['date_elapsed'] else fields['date_added'] }}{% else %}now{% endif %}"
                },
                "date_direct_or": {
                    "text": "{{ fields['date_elapsed'] or fields['date_added'] }}"
                },
            },
        },
    }

    site_res = convert_compat_site(raw, source_file="date_fallback.json", allow_test_invalid=True)
    assert site_res.status == "ok_full", f"unexpected failure: {site_res.reason}"
    assert site_res.site is not None
    validate_site_definition(site_res.site, allow_test_invalid=True)

    date_tpl = site_res.site["torrents"]["fields"]["date"]["template"]
    assert date_tpl == {
        "kind": "coalesce",
        "choices": [
            {"kind": "field_ref", "field": "date_elapsed"},
            {"kind": "field_ref", "field": "date_added"},
            {"kind": "literal", "value": "now"},
        ],
    }
    direct_or_tpl = site_res.site["torrents"]["fields"]["date_direct_or"]["template"]
    assert direct_or_tpl == {
        "kind": "coalesce",
        "choices": [
            {"kind": "field_ref", "field": "date_elapsed"},
            {"kind": "field_ref", "field": "date_added"},
        ],
    }

    card_res = convert_compat_to_cardigann(raw, source_file="date_fallback.json", allow_test_invalid=True)
    assert card_res.cardigann_doc is not None
    assert card_res.yaml_text is not None
    _assert_jackett_schema_valid(card_res.cardigann_doc, context="date_fallback")
    cfields = card_res.cardigann_doc["search"]["fields"]
    assert (
        cfields["date"]["text"]
        == "{{ if .Result.date_elapsed }}{{ .Result.date_elapsed }}{{ else }}{{ if .Result.date_added }}{{ .Result.date_added }}{{ else }}now{{ end }}{{ end }}"
    )
    assert cfields["date_direct_or"]["text"] == "{{ or .Result.date_elapsed .Result.date_added }}"

    # Round-trip back through Cardigann converter cleanly
    rt = convert_cardigann_site(
        safe_load_yaml(card_res.yaml_text),
        source_file="date_fallback.yml",
        allow_test_invalid=True,
    )
    assert rt.site is not None
    validate_site_definition(rt.site, allow_test_invalid=True)


def test_jackett_schema_validator_catches_known_schema_violations() -> None:
    """Sanity check that the official Jackett schema.json validator actually rejects broken docs."""
    validator = _load_jackett_validator()
    sample = json.loads((FIXTURES / "compat_site_schema_samples.json").read_text(encoding="utf-8"))["sites"][0]
    res = convert_compat_to_cardigann(sample, source_file="nexus.json", allow_test_invalid=True)
    assert res.cardigann_doc is not None
    _assert_jackett_schema_valid(res.cardigann_doc, context="valid baseline")

    # 1) Non-schema field key in FieldsBlock
    bad_field = json.loads(json.dumps(res.cardigann_doc))
    bad_field["search"]["fields"]["freedate"] = {"selector": "span"}
    assert list(validator.iter_errors(bad_field))

    # 2) Raw integer / invalid category enum
    bad_cat = json.loads(json.dumps(res.cardigann_doc))
    bad_cat["caps"]["categorymappings"][0]["cat"] = 2000
    assert list(validator.iter_errors(bad_cat))

    # 3) login.test missing required selector
    bad_login = json.loads(json.dumps(res.cardigann_doc))
    bad_login["login"]["test"] = {"path": "torrents.php"}
    assert list(validator.iter_errors(bad_login))

    # 4) dateparse format containing digits
    bad_date = json.loads(json.dumps(res.cardigann_doc))
    bad_date["search"]["fields"]["date"]["filters"] = [{"name": "dateparse", "args": "2006-01-02"}]
    assert list(validator.iter_errors(bad_date))


def test_cardigann_export_issue1_re_search_maps_href_query_to_querystring_and_captures_to_re_replace() -> None:
    raw = {
        "id": "compat-re-search",
        "name": "Compat ReSearch Tracker",
        "domain": "https://research.example.invalid/",
        "category": {"movie": [{"id": 401, "cat": "Movies", "desc": "Movies"}]},
        "search": {"paths": [{"path": "torrents.php"}]},
        "torrents": {
            "list": {"selector": "table.torrents > tr"},
            "fields": {
                "id": {
                    "selector": "a[href*='details.php?id=']",
                    "attribute": "href",
                    "filters": [{"name": "re_search", "args": [r"id=(\d+)", 1]}],
                },
                "category": {
                    "selector": "a[href*='cat=']",
                    "attribute": "href",
                    "filters": [{"name": "re_search", "args": [r"[?&]cat=([0-9]+)", 1]}],
                },
                "imdbid": {
                    "selector": "a[href*='imdb.com/title/tt']",
                    "attribute": "href",
                    "filters": [{"name": "re_search", "args": [r"(tt[0-9]{7,10})", 1]}],
                },
                "title": {
                    "selector": "a.title",
                    "filters": [{"name": "re_search", "args": [r"^\[([^\]]+)\]", 1]}],
                },
                "download": {"selector": "a.dl", "attribute": "href"},
                "size": {
                    "selector": "td.size",
                    "filters": [{"name": "re_search", "args": [r"(\d+(?:\.\d+)?\s*[GMK]i?B)$", 1]}],
                },
                "seeders": {
                    "selector": "td.peers",
                    "filters": [{"name": "re_search", "args": [r"S(\d+)/L(\d+)", 2]}],
                },
                "raw_tag": {
                    "selector": "span.tag",
                    "filters": [{"name": "re_search", "args": [r"tt\d{7,10}", 0]}],
                },
                "plain_id": {
                    "selector": "span.idtext",
                    "filters": [{"name": "re_search", "args": [r"id=(\d+)", 1]}],
                },
            },
        },
    }
    res = convert_compat_to_cardigann(raw, source_file="re_search.json", allow_test_invalid=True)
    assert res.cardigann_doc is not None
    _assert_jackett_schema_valid(res.cardigann_doc, context="re_search")
    fields = res.cardigann_doc["search"]["fields"]

    # Never blindly emits `regexp`
    for fspec in fields.values():
        for flt in fspec.get("filters") or []:
            assert flt["name"] != "regexp"

    # href query-param patterns -> querystring
    assert fields["_id"]["filters"] == [{"name": "querystring", "args": "id"}]
    assert fields["category"]["filters"] == [{"name": "querystring", "args": "cat"}]

    # Plain-text (non-URL attribute) id=(\d+) -> re_replace, NOT querystring
    assert fields["_plain_id"]["filters"][0]["name"] == "re_replace"

    # General capture-group extractions -> re_replace with matching capture semantics
    imdb_flt = fields["imdbid"]["filters"][0]
    assert imdb_flt == {"name": "re_replace", "args": [r"(?s).*?(tt[0-9]{7,10}).*", "$1"]}
    assert re.sub(imdb_flt["args"][0], r"\1", "https://www.imdb.com/title/tt0133093/?ref_=fn") == "tt0133093"

    title_flt = fields["title"]["filters"][0]
    assert title_flt["name"] == "re_replace"
    assert re.sub(title_flt["args"][0], r"\1", "[BluRay] Matrix\nSub") == "BluRay"

    size_flt = fields["size"]["filters"][0]
    assert size_flt["name"] == "re_replace"
    assert re.sub(size_flt["args"][0], r"\1", "Size: 12.5 GiB") == "12.5 GiB"

    seeders_flt = fields["seeders"]["filters"][0]
    assert seeders_flt["args"][1] == "$2"
    assert re.sub(seeders_flt["args"][0], r"\2", "Peers S12/L34 ok") == "34"

    raw_tag_flt = fields["_raw_tag"]["filters"][0]
    assert raw_tag_flt["args"][1] == "$1"
    assert re.sub(raw_tag_flt["args"][0], r"\1", "ref tt1234567 end") == "tt1234567"


def test_cardigann_export_issue2_non_standard_fields_and_template_ref_rewriting() -> None:
    raw = {
        "id": "compat-fields",
        "name": "Compat Fields Tracker",
        "domain": "https://fields.example.invalid/",
        "category": {"movie": [{"id": 1, "cat": "Movies"}]},
        "search": {"paths": [{"path": "torrents.php"}]},
        "torrents": {
            "list": {"selector": "table.torrents > tr"},
            "fields": {
                "id": {"selector": "a.details", "attribute": "href", "filters": [{"name": "re_search", "args": [r"id=(\d+)", 1]}]},
                "freedate": {"selector": "span.free", "attribute": "title"},
                "hit_and_run": {"selector": "img.hr"},
                "labels": {"selector": "span.label"},
                "custom_note": {"selector": "span.note"},
                "category": {"selector": "td.cat"},
                "categorydesc": {"selector": "td.cat-desc"},
                "title": {"text": "Release {{ fields.id }}{% if fields.labels %} [{{ fields.labels }}]{% endif %}"},
                "download": {"text": "download.php?id={{ fields.id }}"},
                "size": {"selector": "td.size"},
                "seeders": {"selector": "td.seeders"},
                "downloadvolumefactor": {"case": {"*": 1, "img.pro_free": 0}},
                "description": {"selector": "td.desc", "remove": "a, img"},
            },
        },
    }
    res = convert_compat_to_cardigann(raw, source_file="fields.json", allow_test_invalid=True)
    assert res.cardigann_doc is not None
    _assert_jackett_schema_valid(res.cardigann_doc, context="non-standard fields")
    fields = res.cardigann_doc["search"]["fields"]

    # Non-standard keys never emitted bare; mapped to `_`-prefixed scratch fields
    for forbidden in ("id", "freedate", "hit_and_run", "labels", "custom_note", "categorydesc"):
        assert forbidden not in fields
    for expected in ("_id", "_freedate", "_hit_and_run", "_labels", "_custom_note", "_categorydesc"):
        assert expected in fields

    # Template references rewritten cleanly to match renamed scratch fields
    assert fields["title"]["text"] == "Release {{ .Result._id }}{{ if .Result._labels }} [{{ .Result._labels }}]{{ end }}"
    assert fields["download"]["text"] == "download.php?id={{ .Result._id }}"

    # Wildcard `*` placed last in case map; `remove`-bearing field placed last in fields
    assert list(fields["downloadvolumefactor"]["case"].keys()) == ["img.pro_free", "*"]
    assert list(fields.keys())[-1] == "description"


def test_cardigann_export_issue3_category_dedup_torznab_enums_and_modes_alignment() -> None:
    raw = {
        "id": "compat-cats",
        "name": "Compat Categories Tracker",
        "domain": "https://cats.example.invalid/",
        "search": {
            "paths": [{"path": "torrents.php"}],
            "imdbid_format": "{imdbid}",
        },
        "category": {
            "movie": [
                {"id": 401, "cat": 2000, "desc": "Movies/电影"},
                {"id": 404, "cat": None, "desc": "Documentary/纪录片"},
                {"id": 405, "cat": "", "desc": "Anime/动漫"},
                {"id": 409, "cat": 2000, "desc": "4K UHD Movies"},
                {"id": 411, "cat": 2050, "desc": "BluRay"},
            ],
            "tv": [
                {"id": 402, "cat": 5000, "desc": "TV Series/剧集"},
                {"id": 404, "cat": None, "desc": "Documentary/纪录片"},
                {"id": 405, "cat": "", "desc": "Anime/动漫"},
            ],
            "music": [
                {"id": 408, "cat": 3000, "desc": "Music/无损 FLAC"},
                {"id": 406, "cat": "Music", "desc": "MV/演唱会"},
                {"id": 412, "cat": "Music", "desc": "Music/音乐"},
            ],
        },
        "torrents": {
            "list": {"selector": "table.torrents > tr"},
            "fields": {
                "title": {"selector": "a.title"},
                "download": {"selector": "a.dl", "attribute": "href"},
                "size": {"selector": "td.size"},
                "seeders": {"selector": "td.seed"},
                "category": {"selector": "td.cat"},
            },
        },
    }
    res = convert_compat_to_cardigann(raw, source_file="cats.json", allow_test_invalid=True)
    assert res.cardigann_doc is not None
    _assert_jackett_schema_valid(res.cardigann_doc, context="categories")

    mappings = res.cardigann_doc["caps"]["categorymappings"]
    pairs = [(m["id"], m["cat"]) for m in mappings]

    # Duplicate IDs across movie & tv buckets (404, 405) are NOT globally swallowed
    assert ("404", "Movies") in pairs
    assert ("404", "TV/Documentary") in pairs
    assert ("405", "Movies") in pairs
    assert ("405", "TV/Anime") in pairs

    # Numeric & missing & alias cats mapped to valid Jackett Torznab string enums (never ints!)
    assert ("401", "Movies") in pairs
    assert ("409", "Movies/UHD") in pairs
    assert ("411", "Movies/BluRay") in pairs
    assert ("402", "TV") in pairs
    assert ("408", "Audio/Lossless") in pairs
    assert ("406", "Audio/Video") in pairs
    assert ("412", "Audio") in pairs
    for m in mappings:
        assert isinstance(m["cat"], str)
        assert not m["cat"].isdigit()

    # caps.modes aligned cleanly with emitted categories
    assert res.cardigann_doc["caps"]["modes"] == {
        "search": ["q"],
        "movie-search": ["q", "imdbid"],
        "tv-search": ["q", "imdbid"],
        "music-search": ["q"],
    }


def test_cardigann_export_issue4_login_test_always_emits_path_and_selector() -> None:
    base = {
        "id": "compat-login-test",
        "name": "Compat Login Test",
        "domain": "https://login.example.invalid/",
        "public": False,
        "login_path": "index.php",
        "category": {"movie": [{"id": 401, "cat": "Movies"}]},
        "search": {"paths": [{"path": "torrents.php"}]},
        "torrents": {
            "list": {"selector": "table.torrents > tr"},
            "fields": {
                "title": {"selector": "a.title"},
                "download": {"selector": "a.dl", "attribute": "href"},
                "size": {"selector": "td.size"},
                "seeders": {"selector": "td.seed"},
                "category": {"selector": "td.cat"},
            },
        },
    }
    res_default = convert_compat_to_cardigann(base, source_file="login1.json", allow_test_invalid=True)
    assert res_default.cardigann_doc is not None
    _assert_jackett_schema_valid(res_default.cardigann_doc, context="login default selector")
    assert res_default.cardigann_doc["login"]["test"] == {
        "path": "index.php",
        "selector": "a[href*=usercp.php]",
    }

    # Custom selector preserved when provided
    custom = json.loads(json.dumps(base))
    custom["login"] = {"test": {"selector": "a[href*='logout.php']"}}
    res_custom = convert_compat_to_cardigann(custom, source_file="login2.json", allow_test_invalid=True)
    assert res_custom.cardigann_doc is not None
    _assert_jackett_schema_valid(res_custom.cardigann_doc, context="login custom selector")
    assert res_custom.cardigann_doc["login"]["test"] == {
        "path": "index.php",
        "selector": "a[href*='logout.php']",
    }

    # Even without login_path, cookie login emits valid login.test with fallback path + default selector
    no_login_path = json.loads(json.dumps(base))
    del no_login_path["login_path"]
    res_fallback = convert_compat_to_cardigann(no_login_path, source_file="login3.json", allow_test_invalid=True)
    assert res_fallback.cardigann_doc is not None
    _assert_jackett_schema_valid(res_fallback.cardigann_doc, context="login fallback path")
    assert res_fallback.cardigann_doc["login"]["test"] == {
        "path": "torrents.php",
        "selector": "a[href*=usercp.php]",
    }


def test_cardigann_export_issue5_dateparse_typed_paths_and_negative_index_contents() -> None:
    raw = {
        "id": "compat-issue5",
        "name": "Compat Issue5 Tracker",
        "domain": "https://issue5.example.invalid/",
        "category": {
            "movie": [{"id": 401, "cat": "Movies"}],
            "tv": [{"id": 402, "cat": "TV"}],
            "music": [{"id": 408, "cat": "Music"}],
        },
        "search": {
            "paths": [
                {"path": "torrents.php", "type": "all"},
                {"path": "music.php", "type": "music"},
            ],
        },
        "torrents": {
            "list": {"selector": "table.torrents > tr"},
            "fields": {
                "title": {"selector": "a.title"},
                "download": {"selector": "a.dl", "attribute": "href"},
                "size": {"selector": "td.size"},
                "seeders": {"selector": "td.seed"},
                "category": {"selector": "td.cat"},
                "date_added": {
                    "selector": "td.date1",
                    "filters": [{"name": "dateparse", "args": "dd.MM.yyyy HH:mm"}],
                },
                "date_strftime": {
                    "selector": "td.date2",
                    "filters": [{"name": "dateparse", "args": "%Y/%m/%d %H:%M:%S"}],
                },
                "date_go": {
                    "selector": "td.date3",
                    "filters": [{"name": "dateparse", "args": "2006-01-02 15:04:05"}],
                },
                "date_noargs": {
                    "selector": "td.date4",
                    "filters": [{"name": "dateparse"}],
                },
                "date_invalid_digits": {
                    "selector": "td.date5",
                    "filters": [{"name": "dateparse", "args": "custom999fmt"}],
                },
                "description": {
                    "selector": "td.embedded",
                    "contents": -1,
                    "remove": "a, img",
                },
                "last_tag": {
                    "selector": "span.tag",
                    "index": -1,
                },
                "second_last_tag": {
                    "selector": "span.tag2",
                    "index": -2,
                },
                "already_positional": {
                    "selector": "td:nth-child(4)",
                    "index": -1,
                },
            },
        },
    }
    res = convert_compat_to_cardigann(raw, source_file="issue5.json", allow_test_invalid=True)
    assert res.cardigann_doc is not None
    _assert_jackett_schema_valid(res.cardigann_doc, context="issue5")

    # 5a) dateparse preserves / normalizes format args (digit-free) instead of hardcoding yyyy-MM-dd HH:mm:ss
    fields = res.cardigann_doc["search"]["fields"]
    assert fields["date"]["filters"] == [{"name": "dateparse", "args": "dd.MM.yyyy HH:mm"}]
    assert fields["date_strftime"]["filters"] == [{"name": "dateparse", "args": "yyyy/MM/dd HH:mm:ss"}]
    assert fields["date_go"]["filters"] == [{"name": "dateparse", "args": "yyyy-MM-dd HH:mm:ss"}]
    assert fields["date_noargs"]["filters"] == [{"name": "fuzzytime"}]
    assert fields["date_invalid_digits"]["filters"] == [{"name": "fuzzytime"}]
    assert "cardigann_export_dateparse_format_fallback_fuzzytime" in res.warnings

    # 5b) Typed music path bound to music categories; general `all` path excludes exclusive music categories
    assert res.cardigann_doc["search"]["paths"] == [
        {"path": "torrents.php", "categories": ["!", "408"]},
        {"path": "music.php", "categories": ["408"]},
    ]

    # 5c) contents: -1 and negative index translated + surfaced via explicit structured conversions
    assert fields["description"]["filters"] == [
        {"name": "trim"},
        {"name": "re_replace", "args": [r"(?s)^.*\n", ""]},
        {"name": "trim"},
    ]
    assert fields["_last_tag"]["selector"] == "span.tag:last-of-type"
    assert fields["_second_last_tag"]["selector"] == "span.tag2:nth-last-of-type(2)"
    assert fields["_already_positional"]["selector"] == "td:nth-child(4)"

    conv_by_field = {c["field"]: c for c in res.conversions}
    assert conv_by_field["description"]["source_key"] == "contents"
    assert conv_by_field["description"]["source_value"] == -1
    assert conv_by_field["description"]["strategy"] == "trailing_line_re_replace_approx"
    assert conv_by_field["_last_tag"]["source_key"] == "index"
    assert conv_by_field["_last_tag"]["source_value"] == -1
    assert conv_by_field["_last_tag"]["strategy"] == "css_last_of_type_approx"
    assert conv_by_field["_second_last_tag"]["strategy"] == "css_nth_last_of_type_approx"
    assert conv_by_field["_already_positional"]["strategy"] == "untranslated_index_preserved_selector"
    assert "conversions" in res.to_dict()

    # Dedicated movie/tv/music search paths each bind to their own category bucket
    typed_only = json.loads(json.dumps(raw))
    typed_only["search"]["paths"] = [
        {"path": "movies.php", "type": "movie"},
        {"path": "tv.php", "type": "tv"},
        {"path": "music.php", "type": "music"},
    ]
    res_typed = convert_compat_to_cardigann(typed_only, source_file="typed.json", allow_test_invalid=True)
    assert res_typed.cardigann_doc is not None
    _assert_jackett_schema_valid(res_typed.cardigann_doc, context="typed search paths")
    assert res_typed.cardigann_doc["search"]["paths"] == [
        {"path": "movies.php", "categories": ["401"]},
        {"path": "tv.php", "categories": ["402"]},
        {"path": "music.php", "categories": ["408"]},
    ]


def test_compat_to_cardigann_rejects_ssrf_and_strips_credentials() -> None:
    bad_ssrf = {
        "id": "bad-ssrf",
        "name": "Local Tracker",
        "domain": "http://127.0.0.1:8080/",
        "torrents": {"list": {"selector": "tr"}},
    }
    res_bad = convert_compat_to_cardigann(bad_ssrf, source_file="bad.json")
    assert res_bad.status == "rejected_security"
    assert res_bad.yaml_text is None

    with_creds = {
        "id": "clean-export",
        "name": "Clean Export Tracker",
        "domain": "https://clean.example.org/",
        "cookie": "session=supersecretvalue999",
        "rss": "https://clean.example.org/rss.php?passkey=mysecretpasskey123",
        "search": {
            "paths": [{"path": "torrents.php?passkey=inlinepasskey456"}],
            "params": {"search": "{keyword}", "apikey": "mysecretapikey789"},
        },
        "torrents": {
            "list": {"selector": "table.torrents > tr"},
            "fields": {"title": {"selector": "a.title"}},
        },
    }
    res_ok = convert_compat_to_cardigann(with_creds, source_file="clean.json")
    assert res_ok.yaml_text is not None
    assert res_ok.cardigann_doc is not None
    _assert_jackett_schema_valid(res_ok.cardigann_doc, context="clean-export")
    assert res_ok.redacted_count >= 4
    for leaked in ("supersecretvalue999", "mysecretpasskey123", "inlinepasskey456", "mysecretapikey789"):
        assert leaked not in res_ok.yaml_text
