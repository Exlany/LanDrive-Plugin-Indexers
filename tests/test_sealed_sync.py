"""Offline tests for private-source sealed-pack sync, no-op reuse, count-only commits, and workflow gates.

All tests use ephemeral random DEKs and synthetic mock directories; zero production keys or real site data.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path
import subprocess
from typing import Any

import pytest

from landrive_pt_sites.cli import main as cli_main
from landrive_pt_sites.models import ValidationError, validate_plugin_manifest
from landrive_pt_sites.sealed_pack import (
    decrypt_sealed_pack,
    generate_ephemeral_dek,
    validate_sealed_pack_in_dir,
)
from landrive_pt_sites.sealed_sync import (
    ALLOWED_SEALED_SYNC_CHANGED_PATHS,
    check_repo_sealed_sync_changed_paths,
    format_sealed_sync_commit_message,
    load_private_overrides,
    load_private_sync_config,
    parse_git_porcelain_paths,
    sync_private_source_to_sealed_pack,
    verify_sealed_sync_changed_paths,
)
from landrive_pt_sites.security import safe_load_yaml, scan_output_redlines
from landrive_pt_sites.sync import write_verified_pack

REPO_ROOT = Path(__file__).resolve().parent.parent


def _sample_public_site(site_id: str, domain: str, *, mirrors: list[str] | None = None) -> dict[str, Any]:
    return {
        "id": site_id,
        "name": f"Public {site_id}",
        "domain": domain,
        "ext_domains": mirrors or [],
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
        },
        "category": {
            "movie": [{"id": "401", "cat": "Movies"}],
            "tv": [],
            "music": [],
        },
        "torrents": {
            "list_selector": "table.torrents > tr",
            "fields": {"title": {"selector": "a.title"}},
        },
    }


def _cardigann_yaml(
    site_id: str,
    domain: str,
    *,
    name: str | None = None,
    extra_links: list[str] | None = None,
    title_selector: str = "a.title",
) -> str:
    links = [f"https://{domain}/"] + [f"https://{m}/" for m in (extra_links or [])]
    links_block = "\n".join(f"  - {u}" for u in links)
    display_name = name or f"Synthetic {site_id}"
    return (
        f"id: {site_id}\n"
        f"name: {display_name}\n"
        "language: zh-CN\n"
        "type: private\n"
        "encoding: UTF-8\n"
        "links:\n"
        f"{links_block}\n"
        "caps:\n"
        "  categorymappings:\n"
        "    - {id: 401, cat: Movies}\n"
        "search:\n"
        "  paths:\n"
        "    - path: torrents.php\n"
        "  rows:\n"
        "    selector: table.torrents > tr\n"
        "  fields:\n"
        "    title:\n"
        f"      selector: {title_selector}\n"
    )


def _sample_plugin_manifest(domains: list[str]) -> dict[str, Any]:
    return {
        "manifest_version": 1,
        "plugin_id": "org.exlany.pt-sites-pack",
        "publisher_id": "org.exlany",
        "version": "0.1.0",
        "host_api_major": 1,
        "config_schema": "schemas/config.json",
        "runtime": {
            "kind": "declarative-pack",
            "engine": "media-rule-engine@1",
            "pack_kind": "pt-resource-pack@1",
            "entry": "pack/site-pack.v1.json",
        },
        "resources": {"max_pack_bytes": 4 * 1024 * 1024},
        "egress_allowlist": [
            {"domain": d, "port": 443, "purpose": "search_and_fetch"}
            for d in sorted(set(domains))
        ],
    }


def _setup_mock_pack(tmp_path: Path) -> tuple[Path, Path]:
    plugin_root = tmp_path / "plugins" / "pt-sites-pack"
    pack_dir = plugin_root / "pack"
    plugin_manifest = plugin_root / "landrive.plugin.json"

    public_sites = [
        _sample_public_site(
            "pub-upstream",
            "pub-upstream.example.org",
            mirrors=["mirror-pub.example.org"],
        ),
        _sample_public_site("pub-www", "www.shared-host.example.org"),
    ]
    write_verified_pack(public_sites, pack_dir, profile="all")
    plugin_manifest.write_text(
        json.dumps(
            _sample_plugin_manifest([
                "pub-upstream.example.org",
                "mirror-pub.example.org",
                "www.shared-host.example.org",
            ]),
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    return pack_dir, plugin_manifest


def test_sync_private_source_applies_overrides_filters_overlaps_ignores_incoming_and_noops(
    tmp_path: Path,
) -> None:
    dek = generate_ephemeral_dek()
    pack_dir, plugin_manifest = _setup_mock_pack(tmp_path)

    private_src = tmp_path / "private-source-stage"
    sites_dir = private_src / "sites"
    overrides_dir = private_src / "overrides"
    incoming_dir = private_src / "incoming"
    archive_dir = private_src / "archive"
    for d in (sites_dir, overrides_dir, incoming_dir, archive_dir):
        d.mkdir(parents=True, exist_ok=True)

    # Active private sites in sites/
    (sites_dir / "priv-one.yml").write_text(
        _cardigann_yaml("priv-one", "priv-one.example.org", name="Private One Secret Name"),
        encoding="utf-8",
    )
    (sites_dir / "priv-two.yml").write_text(
        _cardigann_yaml("priv-two", "priv-two.example.org", name="Private Two Secret Name"),
        encoding="utf-8",
    )
    # Excluded by config.json (even with broken YAML, must be skipped cleanly)
    (sites_dir / "excluded-site.yml").write_text("id: excluded-site\nlinks: [http://insecure.example.org]\n", encoding="utf-8")
    # Overlapping public ID -> must be skipped
    (sites_dir / "pub-upstream.yml").write_text(
        _cardigann_yaml("pub-upstream", "different-domain.example.org"),
        encoding="utf-8",
    )
    # Different ID, but overlapping public mirror domain -> must be skipped
    (sites_dir / "alias-mirror.yml").write_text(
        _cardigann_yaml("alias-mirror", "mirror-pub.example.org"),
        encoding="utf-8",
    )
    # Different ID, overlapping public host modulo www. -> must be skipped
    (sites_dir / "alias-www.yml").write_text(
        _cardigann_yaml("alias-www", "shared-host.example.org"),
        encoding="utf-8",
    )

    # Candidate / backup directories that MUST NEVER be read
    (incoming_dir / "candidate-unreviewed.yml").write_text(
        _cardigann_yaml("candidate-unreviewed", "candidate.example.org"),
        encoding="utf-8",
    )
    (archive_dir / "archived-site.yml").write_text(
        _cardigann_yaml("archived-site", "archived.example.org"),
        encoding="utf-8",
    )

    # config.json with exclude_ids
    (private_src / "config.json").write_text(
        json.dumps({"exclude_ids": ["excluded-site"], "auto_accept_new_sites": False}, indent=2) + "\n",
        encoding="utf-8",
    )

    # overrides/: test BOTH multi-site schema_version: 1 table AND per-site YAML file
    (overrides_dir / ".gitkeep").write_text("", encoding="utf-8")
    (overrides_dir / "site-overrides.yml").write_text(
        (
            "schema_version: 1\n"
            "sites:\n"
            "  priv-one:\n"
            "    reason: Add verified mirror domain\n"
            "    cardigann_patch:\n"
            "      links:\n"
            "        - https://priv-one.example.org/\n"
            "        - https://priv-one-alt.example.org/\n"
            "    site_patch:\n"
            "      result_num: 120\n"
        ),
        encoding="utf-8",
    )
    (overrides_dir / "priv-two.yml").write_text(
        "name: Private Two Overridden\n",
        encoding="utf-8",
    )

    # 1) First sync builds sealed-rules.v1.bin, mounts on manifest, merges egress_allowlist
    res1 = sync_private_source_to_sealed_pack(
        private_src,
        pack_dir,
        dek,
        plugin_manifest_path=plugin_manifest,
    )
    assert res1.source_total == 6
    assert res1.excluded_by_config == 1
    assert res1.converted_valid == 5
    assert res1.overrides_applied_count == 2
    assert res1.skipped_public_id_overlap == 1
    assert res1.skipped_public_domain_overlap == 2
    assert res1.sealed_site_count == 2
    assert res1.skipped_reencryption is False
    assert res1.no_op_empty_initial is False
    assert res1.changed is True
    assert res1.commit_message == "chore(pack): refresh sealed site rules (2 sites)"

    # Verify zero leakage of private site IDs, names, domains, or DEK in summary JSON
    summary_text = json.dumps(res1.to_dict(), ensure_ascii=False)
    for forbidden in (
        "priv-one",
        "priv-two",
        "Private One Secret Name",
        "Private Two Overridden",
        "priv-one.example.org",
        "excluded-site",
        "candidate-unreviewed",
        "archived-site",
        dek.hex(),
        base64.b64encode(dek).decode("ascii"),
    ):
        assert forbidden not in summary_text
    assert scan_output_redlines(summary_text) == []

    # Decrypt and verify overrides took effect and incoming/archive were ignored
    sealed_bin_path = pack_dir / "sealed-rules.v1.bin"
    manifest_after_1 = json.loads((pack_dir / "site-pack.manifest.json").read_text(encoding="utf-8"))
    payload = decrypt_sealed_pack(
        sealed_bin_path,
        dek,
        expected_metadata=manifest_after_1["sealed_pack"],
    )
    by_id = {s["id"]: s for s in payload.sites}
    assert set(by_id.keys()) == {"priv-one", "priv-two"}
    assert by_id["priv-one"]["ext_domains"] == ["priv-one-alt.example.org"]
    assert by_id["priv-one"]["result_num"] == 120
    assert by_id["priv-two"]["name"] == "Private Two Overridden"

    # Egress allowlist includes public + sealed primary + sealed mirror domains (and NOT incoming/archive)
    pm_after_1 = json.loads(plugin_manifest.read_text(encoding="utf-8"))
    validate_plugin_manifest(pm_after_1)
    allowlisted = {e["domain"] for e in pm_after_1["egress_allowlist"]}
    assert allowlisted == {
        "pub-upstream.example.org",
        "mirror-pub.example.org",
        "www.shared-host.example.org",
        "priv-one.example.org",
        "priv-one-alt.example.org",
        "priv-two.example.org",
    }
    assert "candidate.example.org" not in allowlisted
    assert "archived.example.org" not in allowlisted

    # Validate full directory with DEK
    val = validate_sealed_pack_in_dir(
        pack_dir,
        manifest_after_1["sealed_pack"],
        dek_bytes=dek,
        public_site_count=manifest_after_1["site_count"],
        plugin_manifest=pm_after_1,
    )
    assert val["decrypted_verified"] is True

    # 2) Second sync with identical plaintext MUST NOT re-encrypt and MUST be a byte-identical no-op
    bin_bytes_1 = sealed_bin_path.read_bytes()
    manifest_bytes_1 = (pack_dir / "site-pack.manifest.json").read_bytes()
    pm_bytes_1 = plugin_manifest.read_bytes()

    res2 = sync_private_source_to_sealed_pack(
        private_src,
        pack_dir,
        dek,
        plugin_manifest_path=plugin_manifest,
    )
    assert res2.skipped_reencryption is True
    assert res2.changed is False
    assert res2.commit_message is None
    assert res2.plaintext_sha256 == res1.plaintext_sha256
    assert res2.binary_sha256 == res1.binary_sha256
    assert sealed_bin_path.read_bytes() == bin_bytes_1
    assert (pack_dir / "site-pack.manifest.json").read_bytes() == manifest_bytes_1
    assert plugin_manifest.read_bytes() == pm_bytes_1

    # 3) Modifying a private override changes plaintext_sha256 and triggers fresh re-encryption
    (overrides_dir / "priv-two.yml").write_text("name: Private Two Updated Again\n", encoding="utf-8")
    res3 = sync_private_source_to_sealed_pack(
        private_src,
        pack_dir,
        dek,
        plugin_manifest_path=plugin_manifest,
    )
    assert res3.skipped_reencryption is False
    assert res3.changed is True
    assert res3.plaintext_sha256 != res1.plaintext_sha256
    assert res3.binary_sha256 != res1.binary_sha256
    assert sealed_bin_path.read_bytes() != bin_bytes_1
    assert res3.commit_message == "chore(pack): refresh sealed site rules (2 sites)"


def test_sync_private_source_empty_initial_is_clean_noop(tmp_path: Path) -> None:
    dek = generate_ephemeral_dek()
    pack_dir, plugin_manifest = _setup_mock_pack(tmp_path)
    private_src = tmp_path / "private-source-empty"
    (private_src / "sites").mkdir(parents=True)
    # Only site in private source is already covered by public catalog
    (private_src / "sites" / "pub-upstream.yml").write_text(
        _cardigann_yaml("pub-upstream", "pub-upstream.example.org"),
        encoding="utf-8",
    )

    manifest_before = (pack_dir / "site-pack.manifest.json").read_bytes()
    pm_before = plugin_manifest.read_bytes()

    res = sync_private_source_to_sealed_pack(
        private_src,
        pack_dir,
        dek,
        plugin_manifest_path=plugin_manifest,
    )
    assert res.no_op_empty_initial is True
    assert res.skipped_reencryption is True
    assert res.changed is False
    assert res.sealed_site_count == 0
    assert res.commit_message is None
    assert not (pack_dir / "sealed-rules.v1.bin").exists()
    assert (pack_dir / "site-pack.manifest.json").read_bytes() == manifest_before
    assert plugin_manifest.read_bytes() == pm_before


def test_sync_private_error_messages_never_leak_private_site_names_or_credentials(tmp_path: Path) -> None:
    dek = generate_ephemeral_dek()
    pack_dir, _plugin_manifest = _setup_mock_pack(tmp_path)
    private_src = tmp_path / "private-source-bad"
    (private_src / "sites").mkdir(parents=True)

    secret_slug = "ultra-secret-tracker-slug"
    (private_src / "sites" / f"{secret_slug}.yml").write_text(
        f"id: {secret_slug}\nname: Secret Tracker\nlinks:\n  - http://insecure.example.org/\n",
        encoding="utf-8",
    )

    with pytest.raises(ValidationError) as exc_info:
        sync_private_source_to_sealed_pack(private_src, pack_dir, dek)
    err_text = str(exc_info.value)
    assert secret_slug not in err_text
    assert "Secret Tracker" not in err_text
    assert "insecure.example.org" not in err_text

    # Credential literal inside private override must fail closed without leaking filename
    bad_overrides = tmp_path / "bad-overrides"
    bad_overrides.mkdir()
    (bad_overrides / f"{secret_slug}.yml").write_text(
        "passkey: abcdef1234567890abcdef1234567890\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError) as ov_exc:
        load_private_overrides(bad_overrides)
    assert secret_slug not in str(ov_exc.value)
    assert "abcdef1234567890" not in str(ov_exc.value)

    # Malformed config.json exclude_ids fails closed without echoing private ID
    bad_cfg = tmp_path / "config.json"
    bad_cfg.write_text(json.dumps({"exclude_ids": ["BAD ID WITH SPACES"]}), encoding="utf-8")
    with pytest.raises(ValidationError) as cfg_exc:
        load_private_sync_config(bad_cfg)
    assert "BAD ID WITH SPACES" not in str(cfg_exc.value)


def test_commit_message_format_is_neutral_ascii_count_only() -> None:
    assert format_sealed_sync_commit_message(0) == "chore(pack): refresh sealed site rules (0 sites)"
    assert format_sealed_sync_commit_message(1) == "chore(pack): refresh sealed site rules (1 site)"
    assert format_sealed_sync_commit_message(54) == "chore(pack): refresh sealed site rules (54 sites)"
    for n in (0, 1, 54):
        msg = format_sealed_sync_commit_message(n)
        assert msg.isascii()
        assert scan_output_redlines(msg) == []
    with pytest.raises(ValidationError):
        format_sealed_sync_commit_message(-1)
    with pytest.raises(ValidationError):
        format_sealed_sync_commit_message(True)  # type: ignore[arg-type]


def test_changed_paths_whitelist_blocks_yaml_and_private_leaks_without_echoing_names(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # Whitelisted paths pass
    allowed = verify_sealed_sync_changed_paths(sorted(ALLOWED_SEALED_SYNC_CHANGED_PATHS))
    assert set(allowed) == ALLOWED_SEALED_SYNC_CHANGED_PATHS

    # Parsing git porcelain handles modified, untracked, and renamed paths
    parsed = parse_git_porcelain_paths(
        " M plugins/pt-sites-pack/pack/site-pack.manifest.json\n"
        "?? plugins/pt-sites-pack/pack/sealed-rules.v1.bin\n"
        " M plugins/pt-sites-pack/landrive.plugin.json\n"
    )
    assert set(parsed) == ALLOWED_SEALED_SYNC_CHANGED_PATHS
    assert verify_sealed_sync_changed_paths(parsed) == sorted(ALLOWED_SEALED_SYNC_CHANGED_PATHS)

    # Any leaked private .yml or extra-sites modification fails closed WITHOUT echoing the filename
    leaked_name = "super-private-site-name.yml"
    for bad_list in (
        [f"extra-sites/{leaked_name}"],
        [f".private-src/sites/{leaked_name}"],
        ["plugins/pt-sites-pack/pack/site-pack.v1.json"],
        ["README.md"],
    ):
        with pytest.raises(ValidationError) as exc_info:
            verify_sealed_sync_changed_paths(bad_list)
        assert leaked_name not in str(exc_info.value)

    # End-to-end CLI `sealed-pack sync-private` + `sealed-pack check-changed-paths` in a temp git repo
    repo = tmp_path / "mock-repo"
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test Bot"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.invalid"], check=True, capture_output=True)

    # Copy real .gitignore to confirm plugins/pt-sites-pack/pack/sealed-rules.v1.bin is NOT ignored
    (repo / ".gitignore").write_text((REPO_ROOT / ".gitignore").read_text(encoding="utf-8"), encoding="utf-8")
    pack_dir, plugin_manifest = _setup_mock_pack(repo)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "chore: initial mock pack"], check=True, capture_output=True)

    dek = generate_ephemeral_dek()
    env_name = "TEST_TASK_D_EPHEMERAL_DEK_B64"
    monkeypatch.setenv(env_name, base64.b64encode(dek).decode("ascii"))

    private_src = tmp_path / "staged-private"
    (private_src / "sites").mkdir(parents=True)
    (private_src / "sites" / "priv-cli.yml").write_text(
        _cardigann_yaml("priv-cli", "priv-cli.example.org"),
        encoding="utf-8",
    )

    summary_out = tmp_path / "summary.json"
    rc = cli_main([
        "sealed-pack",
        "sync-private",
        "--private-source-dir",
        str(private_src),
        "--pack-dir",
        str(pack_dir),
        "--dek-env",
        env_name,
        "--summary-out",
        str(summary_out),
    ])
    assert rc == 0
    stdout_text = capsys.readouterr().out
    assert "priv-cli" not in stdout_text
    assert dek.hex() not in stdout_text
    summary_doc = json.loads(summary_out.read_text(encoding="utf-8"))
    assert summary_doc["changed"] is True
    assert summary_doc["sealed_site_count"] == 1
    assert summary_doc["commit_message"] == "chore(pack): refresh sealed site rules (1 site)"

    # Verify .gitignore does NOT ignore plugins/pt-sites-pack/pack/sealed-rules.v1.bin
    check_ignore = subprocess.run(
        ["git", "-C", str(repo), "check-ignore", "plugins/pt-sites-pack/pack/sealed-rules.v1.bin"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert check_ignore.returncode == 1, f"sealed-rules.v1.bin must not be git-ignored: {check_ignore.stdout}"

    # Whitelist check passes on the 3 expected files
    changed = check_repo_sealed_sync_changed_paths(repo)
    assert set(changed) == ALLOWED_SEALED_SYNC_CHANGED_PATHS

    rc_check = cli_main(["sealed-pack", "check-changed-paths", "--repo-root", str(repo)])
    assert rc_check == 0
    check_out = json.loads(capsys.readouterr().out)
    assert check_out["clean"] is True
    assert check_out["changed_count"] == 3

    # Dropping an unexpected .yml into the repo makes check-changed-paths fail closed without leaking its name
    (repo / f"{leaked_name}").write_text("id: leaked\n", encoding="utf-8")
    rc_bad = cli_main(["sealed-pack", "check-changed-paths", "--repo-root", str(repo)])
    assert rc_bad == 1
    captured = capsys.readouterr()
    assert leaked_name not in captured.err
    assert leaked_name not in captured.out


def test_weekly_sealed_sync_workflow_conforms_to_security_and_schedule_contract() -> None:
    wf_path = REPO_ROOT / ".github" / "workflows" / "weekly-sealed-sync.yml"
    assert wf_path.is_file()
    raw_text = wf_path.read_text(encoding="utf-8")
    assert scan_output_redlines(raw_text) == []

    doc = safe_load_yaml(raw_text)
    assert isinstance(doc, dict)
    # PyYAML 1.1 parses bare `on` as boolean True unless quoted; support both
    triggers = doc.get("on") if "on" in doc else doc.get(True)
    assert isinstance(triggers, dict)
    assert "pull_request" not in triggers
    assert "pull_request_target" not in triggers
    assert "workflow_dispatch" in triggers
    assert triggers["schedule"] == [{"cron": "30 20 * * 0"}]

    assert doc["permissions"] == {"contents": "write"}
    job = doc["jobs"]["sync_sealed_pack"]
    assert job["runs-on"] == "ubuntu-latest"

    # Verify private checkout uses read-only PAT, persist-credentials: false, and secret repo reference
    checkout_private = [
        s
        for s in job["steps"]
        if isinstance(s.get("with"), dict)
        and s["with"].get("repository") == "${{ secrets.PRIVATE_SOURCE_REPO }}"
    ]
    assert len(checkout_private) == 1
    assert checkout_private[0]["with"]["token"] == "${{ secrets.PRIVATE_SOURCE_READ_TOKEN }}"
    assert checkout_private[0]["with"]["persist-credentials"] is False

    # Verify graceful secret check, cleanup, all gates, and direct non-force push to main
    assert "secrets.PRIVATE_SOURCE_REPO != ''" in raw_text
    assert "secrets.INDEXERS_SEALED_DEK_B64 != ''" in raw_text
    assert "secrets.PRIVATE_SOURCE_READ_TOKEN != ''" in raw_text
    assert "rm -rf .private-src" in raw_text
    assert "sealed-pack sync-private" in raw_text
    assert "sealed-pack check-changed-paths" in raw_text
    assert "uv run pytest" in raw_text
    assert "uv run landrive-pt-sites validate --pack-dir plugins/pt-sites-pack/pack --dek-env INDEXERS_SEALED_DEK_B64" in raw_text
    assert "uv run python scripts/check_redlines.py --repo-root . --check-git-commits" in raw_text
    assert "cargo clippy --workspace --all-targets -- -D warnings" in raw_text
    assert "cargo test --workspace" in raw_text
    assert "git diff --check" in raw_text
    assert "git push origin HEAD:main" in raw_text
    assert "refs/heads/main" in raw_text
    for line in raw_text.splitlines():
        if "git push" in line:
            assert "--force" not in line
            assert " -f" not in line


def test_sync_private_duplicate_ids_and_structured_per_site_overrides(tmp_path: Path) -> None:
    dek = generate_ephemeral_dek()
    pack_dir, plugin_manifest = _setup_mock_pack(tmp_path)

    # Duplicate site IDs inside sites/ must fail closed without echoing the private site ID
    dup_src = tmp_path / "dup-src"
    (dup_src / "sites").mkdir(parents=True)
    secret_dup = "secret-dup-tracker"
    (dup_src / "sites" / "a.yml").write_text(
        _cardigann_yaml(secret_dup, "dup1.example.org"), encoding="utf-8"
    )
    (dup_src / "sites" / "b.yml").write_text(
        _cardigann_yaml(secret_dup, "dup2.example.org"), encoding="utf-8"
    )
    with pytest.raises(ValidationError) as exc_info:
        sync_private_source_to_sealed_pack(dup_src, pack_dir, dek)
    assert secret_dup not in str(exc_info.value)

    # Structured single-site override + multi-site override deep-merge cleanly
    ov_src = tmp_path / "ov-src"
    (ov_src / "sites").mkdir(parents=True)
    (ov_src / "overrides").mkdir(parents=True)
    (ov_src / "sites" / "priv-merge.yml").write_text(
        _cardigann_yaml("priv-merge", "priv-merge.example.org"), encoding="utf-8"
    )
    (ov_src / "overrides" / "01-base.yml").write_text(
        (
            "schema_version: 1\n"
            "sites:\n"
            "  priv-merge:\n"
            "    reason: Base mirror\n"
            "    cardigann_patch:\n"
            "      links:\n"
            "        - https://priv-merge.example.org/\n"
            "        - https://priv-merge-m1.example.org/\n"
        ),
        encoding="utf-8",
    )
    (ov_src / "overrides" / "priv-merge.yml").write_text(
        (
            "reason: Adjust result_num\n"
            "site_patch:\n"
            "  result_num: 150\n"
        ),
        encoding="utf-8",
    )

    res = sync_private_source_to_sealed_pack(
        ov_src,
        pack_dir,
        dek,
        plugin_manifest_path=plugin_manifest,
    )
    assert res.sealed_site_count == 1
    assert res.overrides_applied_count == 1
    assert res.changed is True
    manifest = json.loads((pack_dir / "site-pack.manifest.json").read_text(encoding="utf-8"))
    payload = decrypt_sealed_pack(
        pack_dir / "sealed-rules.v1.bin",
        dek,
        expected_metadata=manifest["sealed_pack"],
    )
    assert len(payload.sites) == 1
    assert payload.sites[0]["ext_domains"] == ["priv-merge-m1.example.org"]
    assert payload.sites[0]["result_num"] == 150
