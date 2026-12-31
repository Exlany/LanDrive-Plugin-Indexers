"""Unit tests for Jackett Cardigann YAML parsing, schema compatibility, and local site overrides."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from landrive_pt_sites.cardigann import _resolve_go_path_or_param, convert_cardigann_site
from landrive_pt_sites.models import ValidationError, validate_site_definition
from landrive_pt_sites.overrides import load_site_overrides
from landrive_pt_sites.security import SecurityRejectionError
from landrive_pt_sites.sync import load_and_convert_directory
from landrive_pt_sites.templates import compile_go_template

SAMPLE_NEXUSPHP_CARDIGANN = """
id: sample-nexus
name: Sample NexusPHP
description: "Sample CHINESE Private Torrent Tracker (NexusPHP)"
language: zh-CN
type: private
encoding: UTF-8
links:
  - https://nexus.example.org/
legacylinks:
  - https://old.nexus.example.org/
  - http://insecure.nexus.example.org/
  - https://leak.onion.ly/
caps:
  categorymappings:
    - {id: 401, cat: Movies, desc: "电影/Movies"}
    - {id: 402, cat: TV, desc: "剧集/TV"}
    - {id: 405, cat: TV/Anime, desc: "动漫/Anime"}
    - {id: 408, cat: Audio/Lossless, desc: "音乐/Music"}
    - {id: 410, cat: PC/Games, desc: "游戏/Games"}
settings:
  - name: cookie
    type: text
  - name: sort
    type: select
    default: 4
  - name: freeleech
    type: checkbox
    default: false
login:
  method: cookie
  inputs:
    cookie: "{{ .Config.cookie }}"
search:
  paths:
    - path: torrents.php
  inputs:
    $raw: "{{ range .Categories }}cat{{.}}=1&{{end}}"
    search: "{{ if .Query.IMDBID }}{{ .Query.IMDBID }}{{ else }}{{ .Keywords }}{{ end }}"
    sort: "{{ .Config.sort }}"
    incldead: 0
  rows:
    selector: table.torrents > tbody > tr:has(table.torrentname)
  fields:
    category:
      selector: a[href^="?cat="]
      attribute: href
      filters:
        - name: querystring
          args: cat
    title_raw:
      selector: a[title][href^="details.php?id="]
      attribute: title
      filters:
        - name: regexp
          args: '([\\u4e00-\\u9fff]+)'
    title_sub:
      selector: td.embedded > span
      optional: true
    title:
      text: "{{ .Result.title_raw }}{{ if .Result.title_sub }} [{{ .Result.title_sub }}]{{ end }}"
    download:
      selector: a[href^="download.php?id="]
      attribute: href
    downloadvolumefactor:
      case:
        img.pro_free: 0
        img.pro_50pctdown: 0.5
        "*": 1
    date:
      selector: td:nth-child(4) > span
      attribute: title
      filters:
        - name: dateparse
          args: "yyyy-MM-dd HH:mm:ss"
"""

SAMPLE_UNIT3D_API_CARDIGANN = """
id: sample-unit3d-api
name: Sample UNIT3D (API)
description: "Sample UNIT3D Private Tracker"
language: en-US
type: private
encoding: UTF-8
links:
  - https://unit3d.example.org/
caps:
  categorymappings:
    - {id: 1, cat: Movies, desc: "Movie"}
    - {id: 2, cat: TV, desc: "TV"}
settings:
  - name: apikey
    type: text
  - name: passkey
    type: text
  - name: single_file_release_use_filename
    type: checkbox
    default: true
login:
  path: api/torrents
  method: get
search:
  paths:
    - path: api/torrents/filter
      response:
        type: json
  headers:
    Authorization: ["Bearer {{ .Config.apikey }}"]
  inputs:
    $raw: "{{ range .Categories }}&categories[]={{.}}{{end}}"
    name: "{{ .Keywords }}"
    perPage: 100
  rows:
    selector: data
    attribute: attributes
  fields:
    _id:
      selector: id
    title:
      selector: name
    download:
      text: "{{ .Config.sitelink }}download.php?id={{ .Result._id }}&passkey={{ .Config.passkey }}"
    size:
      selector: size
"""

SAMPLE_RSS_CARDIGANN = """
id: sample-rss
name: Sample Public RSS
description: "Public RSS Anime Indexer"
language: zh-CN
type: public
encoding: UTF-8
links:
  - https://rss.example.org/
caps:
  categorymappings:
    - {id: anime, cat: TV/Anime, desc: "Anime"}
search:
  paths:
    - path: rss/magnets.xml
      response:
        type: xml
  inputs:
    q: "{{ .Keywords }}"
  rows:
    selector: rss > channel > item
  fields:
    title:
      selector: title
    download:
      selector: enclosure
      attribute: url
"""

# Covers Cardigann v11/v12 schema extensions:
# 1) base64decode / base64encode filters
# 2) settings[].type = "multi-select" with list default
# 3) login.test without `selector` + download.headers
SAMPLE_SCHEMA_COMPAT_CARDIGANN = """
id: sample-schema-compat
name: Sample Cardigann Schema Compat
description: "Tests Cardigann v11/v12 schema extensions"
language: en-US
type: private
encoding: UTF-8
links:
  - https://compat.example.org/
caps:
  categorymappings:
    - {id: 1, cat: Movies, desc: "Movies"}
settings:
  - name: cookie
    type: text
  - name: tags
    type: multi-select
    default:
      - hd
      - free
login:
  method: cookie
  inputs: {}
  test:
    path: index.php
download:
  headers:
    Referer: ["{{ .Config.sitelink }}torrents.php"]
search:
  paths:
    - path: torrents.php
  inputs:
    search: "{{ .Keywords }}"
    tags: "{{ .Config.tags }}"
  rows:
    selector: table.torrents > tr
  fields:
    title:
      selector: a.title
    encoded_link:
      selector: a.dl
      attribute: data-b64
      filters:
        - name: base64decode
    reencoded_token:
      selector: a.dl
      attribute: data-raw
      filters:
        - name: base64encode
"""


def test_convert_nexusphp_cardigann_normalizes_unicode_regex_and_templates() -> None:
    doc = yaml.safe_load(SAMPLE_NEXUSPHP_CARDIGANN)
    res = convert_cardigann_site(doc, source_file="v11/sample-nexus.yml")
    assert res.status == "ok_adapted"
    assert res.framework == "NexusPHP"
    assert res.protocol == "declarative_html"
    assert res.auth_mode == "cookie"
    assert res.site is not None

    site = res.site
    validate_site_definition(site)
    # Insecure http mirror and .onion.ly proxy mirror must be dropped automatically
    assert site["domain"] == "https://nexus.example.org/"
    assert site["ext_domains"] == ["old.nexus.example.org"]

    # Categories mapped cleanly (Anime placed in both tv and movie buckets)
    assert [c["id"] for c in site["category"]["movie"]] == ["401", "405"]
    assert [c["id"] for c in site["category"]["tv"]] == ["402", "405"]
    assert [c["id"] for c in site["category"]["music"]] == ["408"]

    # Unbraced \u4e00-\u9fff normalized into Rust-regex-safe literal UTF-8 range
    title_raw_flt = site["torrents"]["fields"]["title_raw"]["filters"][0]
    assert title_raw_flt["name"] == "re_search"
    assert "\\u4e00" not in title_raw_flt["pattern"]
    assert "一" in title_raw_flt["pattern"]

    # Go template compiled into SafeTemplateExpr AST
    title_tpl = site["torrents"]["fields"]["title"]["template"]
    assert title_tpl["kind"] == "concat"
    assert title_tpl["parts"][0] == {"kind": "field_ref", "field": "title_raw"}
    assert title_tpl["parts"][1]["kind"] == "if_non_empty"
    assert title_tpl["parts"][1]["field"] == "title_sub"

    # Expected declarative engine v1 gaps recorded accurately
    assert "css_pseudo_has" in res.engine_gaps
    assert "filter_dateparse_format_arg_missing_in_engine_v1" in res.engine_gaps
    assert "non_av_categories_no_bucket_in_engine_v1" in res.engine_gaps


def test_convert_unit3d_api_strips_passkey_template_and_maps_category_param() -> None:
    doc = yaml.safe_load(SAMPLE_UNIT3D_API_CARDIGANN)
    res = convert_cardigann_site(doc, source_file="v11/sample-unit3d-api.yml")
    assert res.status == "ok_adapted"
    assert res.framework == "UNIT3D"
    assert res.protocol == "rest_api_key_v1"
    assert res.auth_mode == "apikey_bearer"
    assert res.redacted_count >= 1
    assert res.site is not None

    site = res.site
    validate_site_definition(site)
    assert site["category"]["param"] == "categories[]"

    # Ensure passkey={{ .Config.passkey }} and sitelink prefix were stripped cleanly
    dl_tpl = site["torrents"]["fields"]["download"]["template"]
    assert "passkey" not in str(dl_tpl).lower()
    assert "sitelink" not in str(dl_tpl).lower()
    assert "json_declarative_extraction_missing_in_engine_v1" in res.engine_gaps
    assert "rows_json_attribute_missing_in_engine_v1" in res.engine_gaps


def test_convert_rss_cardigann_produces_rss_feed_spec() -> None:
    doc = yaml.safe_load(SAMPLE_RSS_CARDIGANN)
    res = convert_cardigann_site(doc, source_file="v11/sample-rss.yml")
    assert res.status in ("ok_full", "ok_adapted")
    assert res.framework == "RSS/XML"
    assert res.protocol == "rss_feed"
    assert res.site is not None
    assert res.site["public"] is True
    assert res.site["rss"]["feed_path"] == "rss/magnets.xml"
    assert res.site["rss"]["credential_params"] == []


def test_cardigann_handles_all_three_schema_json_semantic_differences() -> None:
    doc = yaml.safe_load(SAMPLE_SCHEMA_COMPAT_CARDIGANN)
    res = convert_cardigann_site(doc, source_file="v12/sample-schema-compat.yml")
    assert res.status == "ok_adapted"
    assert res.site is not None
    validate_site_definition(res.site)

    # 1) base64decode / base64encode recognized first-class (NOT filter_unknown_*)
    assert "filter_base64decode_missing_in_engine_v1" in res.engine_gaps
    assert "filter_base64encode_missing_in_engine_v1" in res.engine_gaps
    assert not any(g.startswith("filter_unknown_") for g in res.engine_gaps)

    # 2) multi-select list default interpolated cleanly as comma-separated string
    assert res.site["search"]["params"]["tags"] == "hd,free"
    assert "schema_compat_multi_select_setting" in res.engine_gaps

    # 3) login.test.path accepted without required selector and used as login_path fallback
    assert res.site["login_path"] == "index.php"
    assert "download_headers_missing_in_engine_v1" in res.engine_gaps


def test_local_overrides_apply_hdsky_download_referer_and_site_patch(tmp_path: Path) -> None:
    repo_overrides_path = Path(__file__).resolve().parent.parent / "overrides" / "site-overrides.yml"
    overrides = load_site_overrides(repo_overrides_path)
    assert "hdsky" in overrides
    assert overrides["hdsky"]["cardigann_patch"]["download"]["headers"]["Referer"] == [
        "{{ .Config.sitelink }}torrents.php"
    ]

    hdsky_yml = """
id: hdsky
name: HDSky
description: "HDSky is a CHINESE Private Torrent Tracker (NexusPHP)"
language: zh-CN
type: private
encoding: UTF-8
links:
  - https://hdsky.me/
caps:
  categorymappings:
    - {id: 401, cat: Movies, desc: "Movies"}
download:
  method: post
search:
  paths:
    - path: torrents.php
  rows:
    selector: table.torrents > tbody > tr
  fields:
    title:
      selector: a.title
"""
    defs_dir = tmp_path / "defs"
    defs_dir.mkdir()
    (defs_dir / "hdsky.yml").write_text(hdsky_yml, encoding="utf-8")

    # Without override, hdsky has no download.headers gap
    base_res = load_and_convert_directory(defs_dir, format_hint="cardigann")
    assert len(base_res) == 1
    assert base_res[0].override_applied is False
    assert "download_headers_missing_in_engine_v1" not in base_res[0].engine_gaps

    # With local overrides table, hdsky gets download.headers.Referer cleanly layered
    patched_res = load_and_convert_directory(
        defs_dir,
        format_hint="cardigann",
        site_overrides=overrides,
    )
    assert len(patched_res) == 1
    assert patched_res[0].override_applied is True
    assert patched_res[0].site is not None
    validate_site_definition(patched_res[0].site)
    assert "download_headers_missing_in_engine_v1" in patched_res[0].engine_gaps

    # Also verify `site_patch` safely adjusts rate_limit and re-validates fail-closed
    custom_overrides_file = tmp_path / "custom-overrides.yml"
    custom_overrides_file.write_text(
        """
schema_version: 1
sites:
  hdsky:
    reason: "Tighten rate limit for test"
    site_patch:
      rate_limit:
        interval_secs: 60
        max_requests: 6
        min_delay_secs: 5
        timeout_secs: 20
""",
        encoding="utf-8",
    )
    custom_overrides = load_site_overrides(custom_overrides_file)
    custom_res = load_and_convert_directory(
        defs_dir,
        format_hint="cardigann",
        site_overrides=custom_overrides,
    )
    assert custom_res[0].override_applied is True
    assert custom_res[0].site is not None
    assert custom_res[0].site["rate_limit"]["min_delay_secs"] == 5
    assert custom_res[0].site["rate_limit"]["max_requests"] == 6


def test_local_overrides_reject_credentials_alias_bombs_and_unsafe_site_patch(tmp_path: Path) -> None:
    cred_override = tmp_path / "cred.yml"
    cred_override.write_text(
        """
schema_version: 1
sites:
  hdsky:
    reason: "Must fail"
    cardigann_patch:
      login:
        inputs:
          cookie: "uid=1; pass=secretvalue123456"
""",
        encoding="utf-8",
    )
    with pytest.raises(SecurityRejectionError):
        load_site_overrides(cred_override)

    bad_schema = tmp_path / "bad_schema.yml"
    bad_schema.write_text("schema_version: 2\nsites: {}\n", encoding="utf-8")
    with pytest.raises(ValidationError):
        load_site_overrides(bad_schema)

    # Unsafe SSRF mirror inside site_patch must be rejected fail-closed during conversion
    ssrf_override = tmp_path / "ssrf.yml"
    ssrf_override.write_text(
        """
schema_version: 1
sites:
  sample:
    reason: "Invalid mirror"
    site_patch:
      ext_domains:
        - "http://example.org/"
""",
        encoding="utf-8",
    )
    loaded_ssrf = load_site_overrides(ssrf_override)
    site_dir = tmp_path / "defs"
    site_dir.mkdir()
    (site_dir / "sample.yml").write_text(
        """
id: sample
name: Sample
type: private
language: en-US
links:
  - https://sample.example.org/
caps:
  categorymappings:
    - {id: 1, cat: Movies}
search:
  paths:
    - path: torrents.php
  rows:
    selector: table > tr
  fields:
    title:
      selector: a
""",
        encoding="utf-8",
    )
    res = load_and_convert_directory(site_dir, format_hint="cardigann", site_overrides=loaded_ssrf)
    assert res[0].site is None
    assert res[0].status == "failed"
    assert res[0].reason is not None and "site override rejected" in res[0].reason


def test_p1_1_search_area_preserves_imdb_enum_and_dedicated_imdb_param_not_keyword() -> None:
    nexus_doc = yaml.safe_load(
        """
id: sample-imdb-area
name: Sample IMDb Area
description: "Chinese NexusPHP tracker"
language: zh-CN
type: private
links:
  - https://imdbarea.example.org/
settings:
  - name: freeleech
    type: checkbox
    default: false
caps:
  categorymappings:
    - {id: 401, cat: Movies}
search:
  paths:
    - path: Home/{{ if .Keywords }}Search?searchstr={{ .Keywords }}{{ else }}Classic{{ end }}
  inputs:
    search: "{{ if .Query.IMDBID }}{{ .Query.IMDBID }}{{ else }}{{ end }}{{ if and .Query.DoubanID (eq .Query.IMDBID .False) }}{{ .Query.DoubanID }}{{ else }}{{ end }}{{ if and (eq .Query.IMDBID .False) (eq .Query.DoubanID .False) }}{{ .Keywords }}{{ else }}{{ end }}"
    search_area: "{{ if .Query.IMDBID }}4{{ else }}{{ end }}{{ if and .Query.DoubanID (eq .Query.IMDBID .False) }}1{{ else }}{{ end }}{{ if and (eq .Query.IMDBID .False) (eq .Query.DoubanID .False) }}0{{ else }}{{ end }}"
    spstate: "{{ if .Config.freeleech }}2{{ else }}0{{ end }}"
  rows:
    selector: table.torrents > tr
  fields:
    title:
      selector: a.title
"""
    )
    res = convert_cardigann_site(nexus_doc, source_file="sample-imdb-area.yml")
    assert res.site is not None
    validate_site_definition(res.site)
    params = res.site["search"]["params"]
    assert params["search"] == "{keyword}"
    assert params["search_area"] == "4"
    assert params["spstate"] == "0"
    assert res.site["search"]["paths"][0]["path"] == "Home/Search?searchstr={keyword}"

    # Non-IMDb search_area (e.g. .Query.Artist) evaluates cleanly to default "0"
    artist_doc = yaml.safe_load(
        """
id: sample-artist-area
name: Sample Artist Area
language: zh-CN
type: private
links:
  - https://artist.example.org/
caps:
  categorymappings:
    - {id: 1, cat: Audio}
search:
  paths:
    - path: torrents.php
  inputs:
    search: "{{ if .Query.Artist }}{{ .Query.Artist }}{{ else }}{{ .Keywords }}{{ end }}"
    search_area: "{{ if .Query.Artist }}6{{ else }}0{{ end }}"
  rows:
    selector: table.torrents > tr
  fields:
    title:
      selector: a.title
"""
    )
    res_artist = convert_cardigann_site(artist_doc, source_file="artist.yml")
    assert res_artist.site is not None
    assert res_artist.site["search"]["params"]["search"] == "{keyword}"
    assert res_artist.site["search"]["params"]["search_area"] == "0"

    # Dedicated IMDb-only query param must NOT be rewritten to "{keyword}"
    api_doc = yaml.safe_load(
        """
id: sample-dedicated-imdb
name: Sample Dedicated IMDb
language: zh-CN
type: private
links:
  - https://dedimdb.example.org/
caps:
  categorymappings:
    - {id: 1, cat: Movies}
search:
  paths:
    - path: api/torrents
      response:
        type: json
  inputs:
    name: "{{ .Keywords }}"
    imdbId: "{{ .Query.IMDBIDShort }}"
  rows:
    selector: data
  fields:
    title:
      selector: name
"""
    )
    res_api = convert_cardigann_site(api_doc, source_file="api.yml")
    assert res_api.site is not None
    assert res_api.site["search"]["params"]["name"] == "{keyword}"
    assert res_api.site["search"]["params"]["imdbId"] == ""


def test_p1_2_blocks_unexpanded_go_templates_third_party_proxies_and_cred_bypass_in_filters_and_case_map() -> None:
    doc = yaml.safe_load(
        """
id: sample-p1-2
name: Sample P1-2 Guard
language: zh-CN
type: private
links:
  - https://p12.example.org/
caps:
  categorymappings:
    - {id: 401, cat: Movies}
search:
  paths:
    - path: torrents.php
  rows:
    selector: table.torrents > tr
  fields:
    poster:
      selector: img.cover
      attribute: src
      filters:
        - name: prepend
          args: "https://images.weserv.nl/?url={{ .Config.sitelink }}"
        - name: prepend
          args: "https://evil-proxy.example.net/?u="
        - name: replace
          args: ["https://images.weserv.nl/?url=https://via.placeholder.com/600x900&w=180&h=270", ""]
        - name: replace
          args: ["https://via.placeholder.com/90x135", ""]
    description:
      selector: td.desc
      filters:
        - name: prepend
          args: "{{ .Result.description_verified }} "
        - name: append
          args: "{{ .Config.passkey }}"
        - name: replace
          args: ["foo", "https://thirdparty.example.net/x"]
    title:
      selector: a.title
      filters:
        - name: append
          args: "{{ .Result.year }}"
        - name: trim
    uploadvolumefactor:
      case:
        "span:has(img.arrowup)": "{{ .Result.uploadvolumefactor_custom }}"
        "img.cred_leak": "{{ .Config.apikey }}"
        "img.pro_2up": 2
        "*": 1
"""
    )
    res = convert_cardigann_site(doc, source_file="sample-p1-2.yml")
    assert res.site is not None
    validate_site_definition(res.site)

    # All unexpanded Go templates, third-party proxies, and credential interpolations must be gone
    fields = res.site["torrents"]["fields"]
    assert fields["poster"]["filters"] == [
        {"name": "replace", "from": "https://via.placeholder.com/90x135", "to": ""}
    ]
    assert fields["description"]["filters"] == []
    assert fields["title"]["filters"] == [{"name": "strip"}]
    assert fields["uploadvolumefactor"]["case_map"] == {"img.pro_2up": "2", "*": "1"}

    # Credential interpolations in append & case_map must be counted in redacted_count
    assert res.redacted_count >= 2
    assert "filter_go_template_arg_unsupported_in_engine_v1" in res.engine_gaps
    assert "filter_external_url_rejected" in res.engine_gaps
    assert "case_map_go_template_unsupported_in_engine_v1" in res.engine_gaps
    serialized = str(res.site)
    assert "{{" not in serialized
    assert "weserv.nl" not in serialized
    assert "evil-proxy" not in serialized
    assert "passkey" not in serialized
    assert "apikey" not in serialized


def test_p2_1_go_template_else_if_preserves_trailing_text_after_end() -> None:
    tpl_param = "{{ if .Config.flag }}A{{ else if .Config.other }}B{{ else }}C{{ end }}_SUFFIX"
    assert _resolve_go_path_or_param(tpl_param, {"flag": True, "other": False}, [], [0]) == "A_SUFFIX"
    assert _resolve_go_path_or_param(tpl_param, {"flag": False, "other": True}, [], [0]) == "B_SUFFIX"
    assert _resolve_go_path_or_param(tpl_param, {"flag": False, "other": False}, [], [0]) == "C_SUFFIX"

    # Chained else-if without else branch also preserves trailing text
    tpl_chain = (
        "{{ if .Config.a }}1{{ else if .Config.b }}2{{ else if .Config.c }}3{{ end }}_TAIL"
    )
    assert _resolve_go_path_or_param(tpl_chain, {"a": True}, [], [0]) == "1_TAIL"
    assert _resolve_go_path_or_param(tpl_chain, {"b": True}, [], [0]) == "2_TAIL"
    assert _resolve_go_path_or_param(tpl_chain, {"c": True}, [], [0]) == "3_TAIL"
    assert _resolve_go_path_or_param(tpl_chain, {}, [], [0]) == "_TAIL"

    # SafeTemplateExpr AST compiler must keep trailing literal outside else_branch
    ast = compile_go_template("{{ if .Result.a }}A{{ else if .Result.b }}B{{ else }}C{{ end }}_SUFFIX")
    assert ast == {
        "kind": "concat",
        "parts": [
            {
                "kind": "if_non_empty",
                "field": "a",
                "then_branch": {"kind": "literal", "value": "A"},
                "else_branch": {
                    "kind": "if_non_empty",
                    "field": "b",
                    "then_branch": {"kind": "literal", "value": "B"},
                    "else_branch": {"kind": "literal", "value": "C"},
                },
            },
            {"kind": "literal", "value": "_SUFFIX"},
        ],
    }

    ast_no_else = compile_go_template("{{ if .Result.a }}A{{ else if .Result.b }}B{{ end }}_END")
    assert ast_no_else == {
        "kind": "concat",
        "parts": [
            {
                "kind": "if_non_empty",
                "field": "a",
                "then_branch": {"kind": "literal", "value": "A"},
                "else_branch": {
                    "kind": "if_non_empty",
                    "field": "b",
                    "then_branch": {"kind": "literal", "value": "B"},
                    "else_branch": None,
                },
            },
            {"kind": "literal", "value": "_END"},
        ],
    }


def test_p2_2_compile_go_template_handles_multibyte_utf8_and_tabs_without_crashing() -> None:
    ast_cjk = compile_go_template("中" * 100)
    assert ast_cjk["kind"] == "literal"
    assert len(ast_cjk["value"].encode("utf-8")) <= 256
    assert ast_cjk["value"] == "中" * 85

    ast_tab = compile_go_template("hello\tworld\x0b!")
    assert ast_tab == {"kind": "literal", "value": "hello world !"}

    ast_mixed = compile_go_template("前\t" + ("中" * 100) + "{{ .Result.title }}")
    assert ast_mixed["kind"] == "concat"
    assert ast_mixed["parts"][0]["kind"] == "literal"
    assert len(ast_mixed["parts"][0]["value"].encode("utf-8")) <= 256
    assert "\t" not in ast_mixed["parts"][0]["value"]

    # End-to-end inside convert_cardigann_site must not raise ValidationError
    doc = yaml.safe_load(
        """
id: sample-utf8-tab
name: Sample UTF8 Tab
language: zh-CN
type: private
links:
  - https://utf8tab.example.org/
caps:
  categorymappings:
    - {id: 1, cat: Movies}
search:
  paths:
    - path: torrents.php
  rows:
    selector: table.torrents > tr
  fields:
    title:
      text: "hello\\tworld"
    note:
      text: "中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中中"
"""
    )
    res = convert_cardigann_site(doc, source_file="utf8tab.yml")
    assert res.site is not None
    validate_site_definition(res.site)
    assert res.site["torrents"]["fields"]["title"]["template"] == {"kind": "literal", "value": "hello world"}
    assert len(res.site["torrents"]["fields"]["note"]["template"]["value"].encode("utf-8")) <= 256
