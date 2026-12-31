"""Fail-closed security, SSRF, credential, regex, template, redline-gate, and determinism tests."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess

import pytest

from landrive_pt_sites.cardigann import convert_cardigann_site
from landrive_pt_sites.compat_schema import convert_compat_site
from landrive_pt_sites.models import (
    ALLOWED_PROTOCOLS,
    MAX_CATALOG_SITES,
    MAX_DECLARATIVE_PACK_BYTES,
    MAX_SITE_PACK_BYTES,
    ValidationError,
    validate_catalog,
    validate_manifest,
    validate_plugin_manifest,
    validate_site_definition,
)
from landrive_pt_sites.security import (
    SecurityRejectionError,
    contains_credential_literal,
    contains_forbidden_external_brand,
    is_linear_safe_regex,
    normalize_public_domain,
    safe_load_yaml,
    sanitize_relative_path,
    scan_output_redlines,
    scan_repository_redlines,
)
from landrive_pt_sites.sync import fetch_jackett_upstream, validate_git_ref, write_verified_pack
from landrive_pt_sites.templates import TemplateCompileError, compile_go_template, compile_jinja_template


def _build_forbidden_brand_probe() -> str:
    return bytes.fromhex("4d6f766965").decode("ascii") + bytes.fromhex("50696c6f74").decode("ascii")


def _build_internal_doc_ref_probe(num: str = "0001") -> str:
    return bytes.fromhex("414452").decode("ascii") + "-" + num


def _build_internal_item_probe(number: str = "200") -> str:
    return bytes.fromhex("4974656d").decode("ascii") + " " + number


def _build_win_path_probe(drive: str, *parts: str, slash: str = "\\") -> str:
    return f"{drive}:{slash}" + slash.join(parts)


def _build_unix_home_probe(user: str, *parts: str) -> str:
    return "/" + "/".join(("home", user, *parts))


def _build_lab_ip_probe(*octets: str) -> str:
    return ".".join(octets)


def _build_router_host_probe() -> str:
    return bytes.fromhex("696d6d6f7274616c777274").decode("ascii")


def _build_ssh_key_path_probe() -> str:
    dot_ssh = "." + bytes.fromhex("737368").decode("ascii")
    key_name = bytes.fromhex("69645f65643235353139").decode("ascii")
    return f"~/{dot_ssh}/{key_name}"


def _build_pem_header_probe() -> str:
    return (
        "-----"
        + bytes.fromhex("424547494e").decode("ascii")
        + " OPEN"
        + bytes.fromhex("535348").decode("ascii")
        + " "
        + bytes.fromhex("50524956415445").decode("ascii")
        + " "
        + bytes.fromhex("4b4559").decode("ascii")
        + "-----"
    )


@pytest.mark.parametrize(
    "bad_domain",
    [
        "http://example.org/",
        "https://127.0.0.1/",
        f"https://{_build_lab_ip_probe('192', '168', '1', '10')}/",
        f"https://{_build_lab_ip_probe('10', '0', '0', '1')}/",
        "https://100.64.0.1/",
        "https://[::1]/",
        "https://tracker.local/",
        "https://tracker.localhost/",
        "https://tracker.internal/",
        "https://tracker2.postman.i2p/",
        "https://site.onion/",
        "https://abc123.onion.ly/",
        "https://user:pass@example.org/",
        "https://example.org:8443/",
        "https://0x7f.0x0.0x0.0x1/",
        "https://example.invalid/",  # rejected when allow_test_invalid=False
    ],
)
def test_ssrf_domain_guard_rejects_unsafe_origins(bad_domain: str) -> None:
    with pytest.raises(SecurityRejectionError):
        normalize_public_domain(bad_domain, allow_test_invalid=False)


def test_yaml_alias_bomb_rejected() -> None:
    bomb = (
        "id: alias-bomb\n"
        "name: &a Alias\n"
        "domain: https://alpha.example.org/\n"
        "language: *a\n"
    )
    with pytest.raises(SecurityRejectionError):
        safe_load_yaml(bomb)


@pytest.mark.parametrize(
    "bad_regex",
    [
        r"(a+)+$",
        r"foo(?=bar)",
        r"(?<!no)match",
        r"(?>a+)",
        r"(?>foo|bar)",
        r"(foo)\Z",
        r"^abc\Z",
        r"\\\Z",
        r"(abc)\1",
        r"(?P<x>a)(?P=x)",
        r"[\u4e00-\u9fff]",  # unbraced \uXXXX rejected unless normalized first
    ],
)
def test_unsafe_regex_rejected(bad_regex: str) -> None:
    ok, _ = is_linear_safe_regex(bad_regex)
    assert not ok


def test_p0_protocol_enum_matches_rust_serde_snake_case_wire_names() -> None:
    assert ALLOWED_PROTOCOLS == frozenset({
        "declarative_html",
        "torznab",
        "rss_feed",
        "rest_token_v1",
        "rest_api_key_v1",
        "csrf_session_v1",
        "peer_go_v1",
        "open_json_v1",
    })
    for legacy_bad in ("rest_apikey_v1", "peergo_v1"):
        site = _valid_base_site()
        site["protocol"] = legacy_bad
        with pytest.raises(ValidationError):
            validate_site_definition(site)
    for canonical in ("rest_api_key_v1", "peer_go_v1"):
        site = _valid_base_site()
        site["protocol"] = canonical
        validate_site_definition(site)


@pytest.mark.parametrize(
    "bad_tpl",
    [
        "{{ ''.__class__.__mro__ }}",
        "{% for x in y %}{{ x }}{% endfor %}",
        "{% import os %}",
        "{{ fields.a | unknown_filter }}",
    ],
)
def test_unsafe_jinja_templates_rejected(bad_tpl: str) -> None:
    with pytest.raises(TemplateCompileError):
        compile_jinja_template(bad_tpl)


def test_redline_scanner_catches_paths_creds_and_forbidden_brand_without_false_positives() -> None:
    probe = _build_forbidden_brand_probe()
    assert contains_forbidden_external_brand(probe)
    assert contains_forbidden_external_brand(probe.lower())
    assert "forbidden_external_brand" in scan_output_redlines(
        "", parsed_obj={"description": f"Exported from {probe}"}
    )
    assert "local_workstation_path" in scan_output_redlines(
        "", parsed_obj={"name": _build_win_path_probe("E", "Private", "Tracker")}
    )
    assert "local_workstation_path" in scan_output_redlines(
        "", parsed_obj={"name": _build_unix_home_probe("alice", "secrets")}
    )
    assert "credential_literal" in scan_output_redlines(
        "", parsed_obj={"url": "https://example.org/rss?passkey=abcdef123456"}
    )
    assert "private_ip_literal" in scan_output_redlines(
        "", parsed_obj={"url": "https://100.64.1.2/"}
    )
    # CSS selector, regex escape, and web routes like /Home/Episode/ must NOT false-positive
    clean_obj = {
        "selector": 'td[title^="Replies:"]',
        "route": 'a[href^="/Home/Episode/"]',
        "pattern": r"Genre:\s+(.+?)$",
    }
    assert scan_output_redlines(json.dumps(clean_obj), parsed_obj=clean_obj) == []


def test_repository_redline_scanner_catches_forbidden_brand_in_paths_and_content(tmp_path: Path) -> None:
    probe = _build_forbidden_brand_probe()
    (tmp_path / "clean.md").write_text("Neutral compat-site-schema docs\n", encoding="utf-8")
    assert scan_repository_redlines(tmp_path) == []

    bad_content = tmp_path / "notes.md"
    bad_content.write_text(f"Mentions {probe.lower()} in prose\n", encoding="utf-8")
    bad_path = tmp_path / f"{probe.lower()}_adapter.py"
    bad_path.write_text("# empty\n", encoding="utf-8")

    hits = scan_repository_redlines(tmp_path)
    assert any(h.startswith("forbidden_external_brand:content:notes.md:1") for h in hits)
    assert any(h.startswith(f"forbidden_external_brand:path:{probe.lower()}_adapter.py") for h in hits)


def test_repository_redline_scanner_blocks_internal_doc_references(tmp_path: Path) -> None:
    doc_ref = _build_internal_doc_ref_probe("0001")
    other_ref = _build_internal_doc_ref_probe("0042")
    item_ref = _build_internal_item_probe()

    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    (clean_dir / "README.md").write_text(
        "Conforms to LanDrive Plugin Manifest v1. Public address and quadrant notes.\n",
        encoding="utf-8",
    )
    assert scan_repository_redlines(clean_dir) == []
    assert scan_output_redlines("LanDrive Plugin Manifest v1 address", parsed_obj={"text": "LanDrive Plugin Manifest v1"}) == []

    # Catch internal design-doc references in file contents, file paths, and serialized outputs
    bad_dir = tmp_path / "bad"
    bad_dir.mkdir()
    (bad_dir / "README.md").write_text(f"Follows {doc_ref} and {item_ref}.\n", encoding="utf-8")
    (bad_dir / f"{other_ref.lower()}_notes.md").write_text("clean body\n", encoding="utf-8")

    hits = scan_repository_redlines(bad_dir)
    assert any(h == "internal_doc_ref:content:README.md:1" for h in hits)
    assert any(h == f"internal_doc_ref:path:{other_ref.lower()}_notes.md" for h in hits)
    assert "internal_doc_ref" in scan_output_redlines("", parsed_obj={"description": f"Spec {doc_ref}"})
    assert "internal_doc_ref" in scan_output_redlines("", parsed_obj={"gap": f"missing_in_{item_ref.lower().replace(' ', '')}"})


@pytest.mark.parametrize(("probe", "label"), [
    (_build_internal_item_probe("7"), "internal_doc_ref"),
    (_build_internal_item_probe("501"), "internal_doc_ref"),
    (_build_lab_ip_probe("10", "12", "13", "14"), "local_test_env_leak"),
    (_build_lab_ip_probe("172", "19", "30", "40"), "local_test_env_leak"),
    (_build_lab_ip_probe("192", "168", "23", "34"), "local_test_env_leak"),
])
def test_repository_and_history_use_the_same_privacy_rules(tmp_path, monkeypatch, probe, label):
    (tmp_path / "notes.md").write_text(probe, encoding="utf-8")
    (tmp_path / ".git").mkdir()
    # Keep the synthetic history in memory.
    log = subprocess.CompletedProcess([], 0, stdout=f"{'a' * 40} test: sample\n\n{probe}\0")
    monkeypatch.setattr(subprocess, "run", lambda *args, **kwargs: log)
    assert scan_repository_redlines(tmp_path, check_git_commits=True) == [
        f"{label}:content:notes.md:1",
        f"{label}:git_commit:{'a' * 12}",
    ]


def test_repository_redline_scanner_catches_privacy_and_local_env_leaks_in_files_and_commits(
    tmp_path: Path,
) -> None:
    leaks = [
        ("win_users.md", _build_win_path_probe("C", "Users", "alice", "docs"), "local_workstation_path"),
        ("win_code.md", _build_win_path_probe("E", "Code", "demo"), "local_workstation_path"),
        ("win_worktrees.md", _build_win_path_probe("F", "Worktrees", "proj"), "local_workstation_path"),
        ("win_artifacts.md", _build_win_path_probe("F", "Artifacts", "run", slash="/"), "local_workstation_path"),
        ("lab_ip.md", f"router at http://{_build_lab_ip_probe('10', '0', '0', '1')}/", "local_test_env_leak"),
        ("lab_host.md", f"tested on {_build_router_host_probe()} box", "local_test_env_leak"),
        ("ssh_key_ref.md", f"identity file {_build_ssh_key_path_probe()}", "private_key_path"),
        ("pem_path.md", "cert at /etc/ssl/private/tls." + bytes.fromhex("70656d").decode("ascii"), "private_key_path"),
        ("pem_body.txt", _build_pem_header_probe(), "private_key_material"),
    ]
    for filename, body, expected_label in leaks:
        case_dir = tmp_path / filename.replace(".", "_")
        case_dir.mkdir()
        (case_dir / filename).write_text(body + "\n", encoding="utf-8")
        hits = scan_repository_redlines(case_dir)
        assert any(h.startswith(f"{expected_label}:content:{filename}:1") for h in hits), (
            f"expected {expected_label} for {filename}, got {hits}"
        )

    # Tracked private key filename itself (even with empty content) must be rejected
    key_repo = tmp_path / "key_file_repo"
    key_repo.mkdir()
    key_filename = bytes.fromhex("69645f727361").decode("ascii")
    (key_repo / key_filename).write_text("", encoding="utf-8")
    key_hits = scan_repository_redlines(key_repo)
    assert any(h == f"private_key_path:path:{key_filename}" for h in key_hits)

    # Git commit message leak check (local paths, local test env, and private key paths)
    git_repo = tmp_path / "git_leak_repo"
    git_repo.mkdir()
    subprocess.run(["git", "init", "-b", "main", str(git_repo)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(git_repo), "config", "user.name", "Test"], check=True)
    subprocess.run(["git", "-C", str(git_repo), "config", "user.email", "test@example.invalid"], check=True)
    (git_repo / "README.md").write_text("clean content\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(git_repo), "add", "README.md"], check=True)
    bad_msg = (
        f"chore: debug on {_build_router_host_probe()} "
        f"{_build_lab_ip_probe('10', '0', '0', '2')} "
        f"{_build_win_path_probe('F', 'Worktrees', 'demo')} "
        f"{_build_ssh_key_path_probe()}"
    )
    subprocess.run(["git", "-C", str(git_repo), "commit", "-m", bad_msg], check=True, capture_output=True)

    commit_hits = scan_repository_redlines(git_repo, check_git_commits=True)
    assert any(h.startswith("local_workstation_path:git_commit:") for h in commit_hits)
    assert any(h.startswith("local_test_env_leak:git_commit:") for h in commit_hits)
    assert any(h.startswith("private_key_path:git_commit:") for h in commit_hits)


def test_write_verified_pack_is_deterministic_and_detects_tampering(tmp_path: Path) -> None:
    site_doc = {
        "id": "det-site",
        "name": "Deterministic Tracker",
        "links": ["https://det.example.org/"],
        "type": "private",
        "language": "zh-CN",
        "encoding": "UTF-8",
        "caps": {"categorymappings": [{"id": 401, "cat": "Movies"}]},
        "search": {
            "paths": [{"path": "torrents.php"}],
            "rows": {"selector": "table.torrents > tr"},
            "fields": {"title": {"selector": "a.title"}},
        },
    }
    conv = convert_cardigann_site(site_doc, source_file="det.yml")
    assert conv.site is not None

    first = write_verified_pack([conv.site], tmp_path, profile="test")
    first_cat = first.catalog_path.read_bytes()
    first_man = first.manifest_path.read_bytes()

    second = write_verified_pack([conv.site], tmp_path, profile="test")
    assert second.catalog_path.read_bytes() == first_cat
    assert second.manifest_path.read_bytes() == first_man

    # Tampered catalog fails digest check
    manifest = json.loads(first_man.decode("utf-8"))
    catalog = json.loads(first_cat.decode("utf-8"))
    with pytest.raises(ValidationError):
        validate_manifest(manifest, first_cat + b" ", catalog)


def test_compat_schema_rejects_credential_leak_in_field_filter() -> None:
    bad = {
        "id": "bad-cred-flt",
        "name": "Bad Cred Filter",
        "domain": "https://bad.example.org/",
        "torrents": {
            "list": {"selector": "tr"},
            "fields": {
                "download": {
                    "selector": "a",
                    "filters": [{"name": "appendright", "args": "&passkey=realuserkey999"}],
                }
            },
        },
    }
    res = convert_compat_site(bad, source_file="bad.json")
    assert res.status == "failed"
    assert res.site is None


def _valid_base_site() -> dict:
    return {
        "id": "valid-site",
        "name": "Valid Site",
        "domain": "https://valid.example.org/",
        "ext_domains": [],
        "public": False,
        "language": "zh",
        "encoding": "UTF-8",
        "media_type": "all",
        "protocol": "declarative_html",
        "result_num": 100,
        "login_path": "login.php",
        "search": {
            "paths": [{"path": "torrents.php", "media_type": "all", "method": "get"}],
            "params": {"search": "{keyword}"},
            "batch": None,
            "imdbid_format": None,
            "result_media_type": None,
        },
        "browse": None,
        "category": {
            "field": None,
            "delimiter": None,
            "param": None,
            "movie": [{"id": "401", "cat": "Movies", "desc": "Movies", "param": None, "value": None}],
            "tv": [],
            "music": [],
        },
        "torrents": {
            "list_selector": "table.torrents > tr",
            "fields": {"title": {"selector": "a.title", "selectors": [], "case_map": {}, "filters": []}},
        },
        "rss": None,
        "rate_limit": {"interval_secs": 60, "max_requests": 15, "min_delay_secs": 2, "timeout_secs": 20},
        "promotion_rules": {
            "default_download_percent": 100,
            "default_upload_percent": 100,
            "free_tags": [],
            "half_tags": [],
            "double_upload_tags": [],
            "hr_tags": [],
        },
    }


def test_p2_1_models_parity_rejects_category_cred_leak_and_invalid_fields() -> None:
    # 1) Category entry with credential param name rejected by both compat converter & validate_site_definition
    compat_bad_cat = {
        "id": "cat-cred-leak",
        "name": "Cat Cred Leak",
        "domain": "https://catleak.example.org/",
        "category": {
            "movie": [{"id": "1", "cat": "Movies", "param": "passkey", "value": "secret123456"}]
        },
        "torrents": {"list": {"selector": "table > tr"}},
    }
    res = convert_compat_site(compat_bad_cat, source_file="catleak.json")
    assert res.status == "failed"
    assert res.site is None

    # 2) Category top-level & entry field bounds
    s = _valid_base_site()
    s["category"]["param"] = "passkey"
    with pytest.raises(ValidationError):
        validate_site_definition(s)

    s = _valid_base_site()
    s["category"]["field"] = ""
    with pytest.raises(ValidationError):
        validate_site_definition(s)

    s = _valid_base_site()
    s["category"]["delimiter"] = "x" * 33
    with pytest.raises(ValidationError):
        validate_site_definition(s)

    s = _valid_base_site()
    s["category"]["movie"][0]["desc"] = "bad\nline"
    with pytest.raises(ValidationError):
        validate_site_definition(s)

    s = _valid_base_site()
    s["category"]["movie"][0]["value"] = "passkey=realkey999"
    with pytest.raises(ValidationError):
        validate_site_definition(s)

    # 3) search.batch & search.imdbid_format validation
    s = _valid_base_site()
    s["search"]["batch"] = {"delimiter": "", "space_replace": "_"}
    with pytest.raises(ValidationError):
        validate_site_definition(s)

    s = _valid_base_site()
    s["search"]["batch"] = {"delimiter": " ", "space_replace": "_" * 17}
    with pytest.raises(ValidationError):
        validate_site_definition(s)

    s = _valid_base_site()
    s["search"]["batch"] = {"delimiter": " ", "extra": "nope"}
    with pytest.raises(ValidationError):
        validate_site_definition(s)

    s = _valid_base_site()
    s["search"]["imdbid_format"] = "tt{imdbid}\n"
    with pytest.raises(ValidationError):
        validate_site_definition(s)

    # 4) rss array limits & control chars
    s = _valid_base_site()
    s["rss"] = {
        "feed_path": "rss.xml",
        "preserve_params": ["ok\nbad"],
        "credential_params": [],
        "expired_markers": [],
        "fields": {},
    }
    with pytest.raises(ValidationError):
        validate_site_definition(s)

    s = _valid_base_site()
    s["rss"] = {
        "feed_path": "rss.xml",
        "preserve_params": [f"p{i}" for i in range(33)],
        "credential_params": [],
        "expired_markers": [],
        "fields": {},
    }
    with pytest.raises(ValidationError):
        validate_site_definition(s)

    s = _valid_base_site()
    s["rss"] = {
        "feed_path": "rss.xml",
        "preserve_params": [],
        "credential_params": [f"c{i}" for i in range(17)],
        "expired_markers": [],
        "fields": {},
    }
    with pytest.raises(ValidationError):
        validate_site_definition(s)

    # 5) promotion_rules tag list limits & non-empty items
    s = _valid_base_site()
    s["promotion_rules"]["free_tags"] = [""] * 40
    with pytest.raises(ValidationError):
        validate_site_definition(s)

    s = _valid_base_site()
    s["promotion_rules"]["hr_tags"] = [""]
    with pytest.raises(ValidationError):
        validate_site_definition(s)

    # 6) rate_limit rejects booleans (isinstance(True, int) == True in Python)
    s = _valid_base_site()
    s["rate_limit"]["timeout_secs"] = True
    with pytest.raises(ValidationError):
        validate_site_definition(s)


def test_p2_2_security_malformed_urls_cred_prefixes_path_traversal_and_regex_hardening() -> None:
    # 1) Malformed URLs raise SecurityRejectionError (not raw ValueError) and do not crash converter
    for malformed in ("https://example.org:99999/", "https://example.org:abc/", "https://[::1/"):
        with pytest.raises(SecurityRejectionError):
            normalize_public_domain(malformed)

    bad_doc = {
        "id": "malformed-url-site",
        "name": "Malformed URL",
        "links": ["https://example.org:99999/"],
        "type": "private",
        "language": "zh-CN",
        "search": {"paths": [{"path": "torrents.php"}], "rows": {"selector": "tr"}, "fields": {}},
    }
    conv = convert_cardigann_site(bad_doc, source_file="malformed.yml")
    assert conv.status == "rejected_security"
    assert conv.site is None

    # 2) torrent_pass=, secret=, sig= prefixes detected consistently without false positives on design=/assign=
    for cred_sample in (
        "https://example.org/rss?torrent_pass=realpasskey123456",
        "https://example.org/rss?secret=hardcoded123456",
        "https://example.org/rss?sig=signedvalue123456",
    ):
        assert contains_credential_literal(cred_sample)
        with pytest.raises(SecurityRejectionError):
            normalize_public_domain(cred_sample)
        assert "credential_literal" in scan_output_redlines(cred_sample, parsed_obj={"u": cred_sample})

    assert not contains_credential_literal("https://example.org/?design=modern&assign=1")

    redacted = [0]
    ast = compile_go_template(
        "{{ .Result.id }}&torrent_pass=hardcoded123456",
        redacted_counter=redacted,
    )
    assert redacted[0] >= 1
    assert "hardcoded123456" not in str(ast)

    redacted2 = [0]
    ast2 = compile_go_template(
        "{{ .Result.id }}&secret=hardcoded123456",
        redacted_counter=redacted2,
    )
    assert redacted2[0] >= 1
    assert "hardcoded123456" not in str(ast2)

    # 3) Backslash and percent-encoded path traversal rejected
    for unsafe_path in (
        r"\..\admin.php",
        r"/\evil.com/path",
        "torrents.php/..%2fadmin.php",
        "torrents.php/%2e%2e/admin.php",
        "torrents.php/%252e%252e%252fadmin.php",
    ):
        with pytest.raises(SecurityRejectionError):
            sanitize_relative_path(unsafe_path)
        s = _valid_base_site()
        s["login_path"] = unsafe_path
        with pytest.raises(ValidationError):
            validate_site_definition(s)

    # 4) Nested paren quantifiers, brace quantifiers, overlapping alternations, and huge repeat bounds rejected
    for unsafe_re in (
        r"((a)+)+",
        r"(a+){2,}",
        r"(a{1,5}){1,5}",
        r"(a|aa)+$",
        r"a{1000}{1000}",
        r"a{500}",
        r"a{5}{5}",
    ):
        ok, _ = is_linear_safe_regex(unsafe_re)
        assert not ok, f"unsafe regex unexpectedly passed: {unsafe_re}"

    # Legitimate Cardigann patterns still pass
    for safe_re in (
        r"第(\d+(?:-\d+)?)集",
        r"(\d{4}/\d{1,2}/\d{1,2}[\s\xa0]+\d{1,2}:\d{2})",
        r"show-([0-9A-Fa-f]{40})",
        r"(foo|bar)+",
        r"literal\\Z",
    ):
        ok, err = is_linear_safe_regex(safe_re)
        assert ok, f"legitimate regex unexpectedly rejected ({err}): {safe_re}"


def test_p2_4_sync_validates_git_ref_and_fetches_specific_ref_shallow(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Reject git option injection and malformed refs
    for bad_ref in ("-f", "--upload-pack=evil", "main..other", "HEAD@{0}", "bad ref", "", "foo.lock"):
        with pytest.raises(SecurityRejectionError):
            validate_git_ref(bad_ref)

    assert validate_git_ref("303e6c4aa4c6ef993381e00e68963bc10364cd9e") == "303e6c4aa4c6ef993381e00e68963bc10364cd9e"
    assert validate_git_ref("v0.22.100") == "v0.22.100"

    calls: list[list[str]] = []

    def fake_run(cmd: list[str], check: bool = False, **_kwargs: object) -> None:
        calls.append(cmd)
        if cmd[:2] == ["git", "clone"]:
            repo_path = Path(cmd[-1])
            (repo_path / ".git").mkdir(parents=True, exist_ok=True)

    def fake_check_output(cmd: list[str], text: bool = True, **_kwargs: object) -> str:
        calls.append(cmd)
        return "303e6c4aa4c6ef993381e00e68963bc10364cd9e\n"

    monkeypatch.setattr("landrive_pt_sites.sync.subprocess.run", fake_run)
    monkeypatch.setattr("landrive_pt_sites.sync.subprocess.check_output", fake_check_output)

    # Fresh clone with explicit --ref fetches that ref shallowly and checks out FETCH_HEAD
    _, sha = fetch_jackett_upstream(tmp_path, ref="303e6c4aa4c6")
    assert sha == "303e6c4aa4c6ef993381e00e68963bc10364cd9e"
    assert any(
        c[-4:] == ["--depth", "1", "--", "origin"] or c[-5:] == ["--depth", "1", "--", "origin", "303e6c4aa4c6"]
        for c in calls
    )
    assert any(c[-5:] == ["--depth", "1", "--", "origin", "303e6c4aa4c6"] for c in calls)
    assert any(c[-3:] == ["checkout", "--force", "FETCH_HEAD"] for c in calls)

    # Subsequent update on existing clone with --ref also fetches ref shallowly + FETCH_HEAD
    calls.clear()
    fetch_jackett_upstream(tmp_path, ref="303e6c4aa4c6")
    assert any(c[-5:] == ["--depth", "1", "--", "origin", "303e6c4aa4c6"] for c in calls)
    assert any(c[-3:] == ["checkout", "--force", "FETCH_HEAD"] for c in calls)


def test_full_catalog_validation_limits_allow_1024_sites_and_4mib_fail_closed() -> None:
    assert MAX_CATALOG_SITES == 1024
    assert MAX_SITE_PACK_BYTES == 4 * 1024 * 1024
    assert MAX_DECLARATIVE_PACK_BYTES == 4 * 1024 * 1024

    base = _valid_base_site()
    # 1025 sites must still be rejected fail-closed
    oversized_sites = [{**base, "id": f"site-{i:04d}"} for i in range(MAX_CATALOG_SITES + 1)]
    with pytest.raises(ValidationError, match="MAX_CATALOG_SITES"):
        validate_catalog({"schema_version": 1, "sites": oversized_sites}, enforce_site_limit=True)

    # Plugin manifest max_pack_bytes > 4 MiB must be rejected fail-closed
    bad_plugin_manifest = {
        "manifest_version": 1,
        "plugin_id": "org.example.pack",
        "publisher_id": "org.example",
        "version": "0.1.0",
        "host_api_major": 1,
        "config_schema": "schemas/config.json",
        "runtime": {
            "kind": "declarative-pack",
            "engine": "media-rule-engine@1",
            "pack_kind": "pt-resource-pack@1",
            "entry": "pack/site-pack.v1.json",
        },
        "resources": {"max_pack_bytes": MAX_DECLARATIVE_PACK_BYTES + 1},
        "egress_allowlist": [],
    }
    with pytest.raises(ValidationError, match="max_pack_bytes"):
        validate_plugin_manifest(bad_plugin_manifest)
