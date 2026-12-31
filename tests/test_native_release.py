"""Exercise the release scripts without network access or platform SDKs."""

import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
from zipfile import ZipFile

import pytest
import yaml

from landrive_pt_sites.artifacts import canonical_entry_path, compute_binary_digest, verify_targets
from landrive_pt_sites.models import ValidationError
from landrive_pt_sites.native_adapters import load_and_validate_sites_catalog, verify_package_manifest_and_schemas

ROOT = Path(__file__).resolve().parents[1]
PACKAGES = ("pt-api-adapters", "pt-api-adapters-ext")
SITES = ROOT / "plugins" / PACKAGES[0] / "sites.v1.json"
PLATFORMS = {
    ("linux", "x86_64"): "x86_64-unknown-linux-gnu",
    ("linux", "aarch64"): "aarch64-unknown-linux-gnu",
    ("macos", "aarch64"): "aarch64-apple-darwin",
    ("windows", "x86_64"): "x86_64-pc-windows-msvc",
}


def _script(name, *args):
    # The release jobs do not install the rule conversion dependencies.
    return subprocess.run(
        [sys.executable, "-S", ROOT / "scripts" / name, *args],
        capture_output=True, text=True, check=False,
    )


def _binary(os, arch):
    data = bytearray(2048)
    if os == "linux":
        data[:6] = b"\x7fELF\x02\x01"
        data[18] = 62 if arch == "x86_64" else 183
    elif os == "macos":
        data[:8] = b"\xcf\xfa\xed\xfe\x0c\x00\x00\x01"
    else:
        data[:2] = b"MZ"
        data[60] = 128
        data[128:134] = b"PE\x00\x00\x64\x86"
    return bytes(data)


def _stage(inputs, os, arch, data):
    folder = inputs / f"bin-{os}-{arch}"
    folder.mkdir(parents=True, exist_ok=True)
    binary = folder / Path(canonical_entry_path(os, arch)).name
    binary.write_bytes(data)
    args = ["--target", f"{os}:{arch}:{binary}", "--sites", SITES, "--verify-egress"]
    for name in PACKAGES:
        target = folder / f"{name}.json"
        shutil.copyfile(ROOT / "plugins" / name / "landrive.plugin.json", target)
        args.extend(["--manifest", target])
    result = _script("stamp_native_targets.py", *args, "--stamp", "--verify")
    assert result.returncode == 0, result.stderr
    return binary


def test_matrix_and_publish_dependencies():
    workflow = ROOT / ".github/workflows/package-native-plugin.yml"
    doc = yaml.load(workflow.read_bytes(), Loader=yaml.BaseLoader)
    assert set(doc["on"]) == {"push", "workflow_dispatch"}
    assert doc["on"]["push"] == {"tags": ["v*"]}
    assert doc["permissions"] == {"contents": "read"}
    jobs = doc["jobs"]
    assert jobs["build-targets"]["needs"] == "preflight"
    assert jobs["stamp-and-verify"]["needs"] == "build-targets"
    matrix = jobs["build-targets"]["strategy"]["matrix"]["include"]
    assert len(matrix) == 4
    assert {(p["target_os"], p["target_arch"]): p["rust_target"] for p in matrix} == PLATFORMS
    assert all(
        len(step["uses"].split("@")[-1]) == 40
        for job in jobs.values() for step in job["steps"] if "uses" in step
    )


def test_release_archives_are_reproducible_and_reject_corrupted_inputs(tmp_path):
    inputs = tmp_path / "inputs"
    binaries = {(os, arch): _stage(inputs, os, arch, _binary(os, arch)) for os, arch in PLATFORMS}

    def package(output):
        return _script("package_native_plugins.py", "--inputs", inputs, "--output", output)

    first, second = tmp_path / "first", tmp_path / "second"
    for output in (first, second):
        result = package(output)
        assert result.returncode == 0, result.stderr
        for path in binaries.values():
            path.touch()
    assert (first / "SHA256SUMS").read_bytes() == (second / "SHA256SUMS").read_bytes()
    sums = (first / "SHA256SUMS").read_text(encoding="ascii").splitlines()
    assert len(sums) == 2
    for name in PACKAGES:
        archive = first / f"{name}.zip"
        assert archive.read_bytes() == (second / archive.name).read_bytes()
        assert f"{hashlib.sha256(archive.read_bytes()).hexdigest()}  {archive.name}" in sums
        with ZipFile(archive) as bundle:
            manifest = json.loads(bundle.read("landrive.plugin.json"))
            assert manifest["plugin_id"] == f"org.exlany.{name}"
            assert {"README.md", "BUILD.md", "LICENSE"} <= set(bundle.namelist())
            assert manifest["config_schema"] in bundle.namelist()
            assert manifest["metadata"]["icon"]["path"] in bundle.namelist()
            assert manifest["provides"][0]["input_schema"] in bundle.namelist()
            assert manifest["provides"][0]["output_schema"] in bundle.namelist()
            assert ("sites.v1.json" in bundle.namelist()) == (name == PACKAGES[0])
            targets = manifest["runtime"]["targets"]
            assert [(t["os"], t["arch"]) for t in targets] == sorted(PLATFORMS)
            for target in targets:
                entry = target["entry"]
                data = bundle.read(entry)
                assert data == _binary(target["os"], target["arch"])
                assert hashlib.sha256(data).hexdigest() == target["sha256"]
                assert len(data) == target["byte_length"]
                assert (bundle.getinfo(entry).external_attr >> 16) & 0o777 == 0o755

    out = tmp_path / "failed"
    binary = binaries["linux", "aarch64"]
    binary.write_bytes(_binary("linux", "x86_64"))
    assert "sha256 mismatch" in package(out).stderr
    _stage(inputs, "linux", "aarch64", binary.read_bytes())
    assert "executable format" in package(out).stderr
    binary.parent.rename(inputs / "unexpected")
    assert "exactly four" in package(out).stderr
    assert not out.exists()


def test_target_verification_rejects_extra_reordered_or_ambiguous_entries(tmp_path):
    specs, targets = [], []
    for os, arch in sorted(PLATFORMS):
        path = tmp_path / f"{os}-{arch}"
        path.write_bytes(_binary(os, arch))
        specs.append((os, arch, path))
        digest, length = compute_binary_digest(path)
        targets.append(dict(os=os, arch=arch, entry=canonical_entry_path(os, arch), sha256=digest, byte_length=length))
    verify_targets(targets, specs[::-1])
    with pytest.raises(ValidationError, match="target set"):
        verify_targets(targets, specs[:1])
    with pytest.raises(ValidationError, match="order"):
        verify_targets(targets[::-1], specs)
    for change in ({"entry": "../other"}, {"extra": True}, {"byte_length": 2048.0}):
        with pytest.raises(ValidationError):
            verify_targets([dict(targets[0], **change), *targets[1:]], specs)
    with specs[0][2].open("wb") as file:
        file.truncate(32 * 1024 * 1024 + 1)
    with pytest.raises(ValidationError, match="exceeds"):
        compute_binary_digest(specs[0][2])


@pytest.mark.parametrize("encoding", ["utf-8", "utf-16-le"])
def test_stamping_rejects_build_paths_across_read_boundaries(tmp_path, monkeypatch, encoding):
    root = tmp_path / "build-cache"
    monkeypatch.setenv("CARGO_HOME", str(root))
    path = tmp_path / "binary"
    path.write_bytes(b"X" * (256 * 1024 - 5) + str(root / "source.rs").encode(encoding))
    with pytest.raises(ValidationError, match="local build path") as error:
        compute_binary_digest(path)
    assert str(root) not in str(error.value)


def test_missing_schema_and_ambiguous_manifest_fail_closed(tmp_path):
    folder = tmp_path / PACKAGES[0]
    shutil.copytree(SITES.parent, folder)
    (folder / "schemas/config.schema.json").unlink()
    catalog = load_and_validate_sites_catalog(SITES)
    errors = verify_package_manifest_and_schemas(catalog, "org.exlany.pt-api-adapters", folder)
    assert any("missing schema" in message for message in errors)
    manifest = folder / "landrive.plugin.json"
    original = json.loads(manifest.read_bytes())
    for change in ({"manifest_version": True}, {"manifest_version": 1.0}, {"runtime": {}}):
        manifest.write_bytes(json.dumps(dict(original, **change)).encode())
        result = _script("stamp_native_targets.py", "--manifest", manifest, "--sites", SITES, "--verify-egress")
        assert result.returncode == 1 and "Traceback" not in result.stderr
