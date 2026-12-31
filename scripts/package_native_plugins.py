#!/usr/bin/env python3
"""Bundle verified matrix outputs into deterministic, installable native plugin ZIPs."""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
import shutil
import stat
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile, ZipInfo

from stamp_native_targets import (
    TargetSpec,
    canonical_entry_path,
    read_manifest,
    stamp_manifest,
    verify_manifest_egress,
    verify_manifest_targets,
)

PLUGINS = Path(__file__).resolve().parents[1] / "plugins"
PACKAGES = ("pt-api-adapters", "pt-api-adapters-ext")
SITES = PLUGINS / PACKAGES[0] / "sites.v1.json"
TARGETS = (("linux", "x86_64"), ("linux", "aarch64"), ("macos", "aarch64"), ("windows", "x86_64"))
COMMON_FILES = (
    "README.md",
    "BUILD.md",
    "LICENSE",
    "assets/icon.svg",
    "schemas/config.schema.json",
    "schemas/subscription-backend.input.schema.json",
    "schemas/subscription-backend.output.schema.json",
)


def check_platform(spec: TargetSpec) -> None:
    """Confirm the executable format and CPU independently of directory labels."""
    os, arch, path = spec
    with path.open("rb") as binary:
        header = binary.read(64)
        if os == "linux":
            machine = {"x86_64": 62, "aarch64": 183}[arch]
            if header.startswith(b"\x7fELF\x02\x01") and int.from_bytes(header[18:20], "little") == machine:
                return
        elif os == "macos":
            if header.startswith(b"\xcf\xfa\xed\xfe\x0c\x00\x00\x01"):
                return
        elif os == "windows" and header.startswith(b"MZ"):
            binary.seek(int.from_bytes(header[60:64], "little"))
            if binary.read(6) == b"PE\x00\x00\x64\x86":
                return
    raise ValueError(f"unexpected executable format for {os}/{arch}")


def verify_inputs(inputs: Path) -> list[TargetSpec]:
    if {p.name for p in inputs.iterdir()} != {f"bin-{os}-{arch}" for os, arch in TARGETS}:
        raise ValueError("expected exactly four matrix outputs")
    specs = []
    for os, arch in TARGETS:
        folder = inputs / f"bin-{os}-{arch}"
        binary = folder / Path(canonical_entry_path(os, arch)).name
        if folder.is_symlink() or {p.name for p in folder.iterdir()} != {
            binary.name, *(f"{name}.json" for name in PACKAGES)
        }:
            raise ValueError(f"unexpected files for {os}/{arch}")
        spec = (os, arch, binary)
        for name in PACKAGES:
            staged = folder / f"{name}.json"
            verify_manifest_targets(staged, [spec])
            verify_manifest_egress(staged, SITES)
            if read_manifest(staged)["plugin_id"] != f"org.exlany.{name}":
                raise ValueError("incorrect staged plugin identity")
        check_platform(spec)
        specs.append(spec)
    return specs


def build_archive(name: str, specs: list[TargetSpec], work: Path) -> Path:
    source = PLUGINS / name
    manifest = work / "landrive.plugin.json"
    # Start from the original each time so an idempotent rewrite cannot mask
    # ordering differences. Never change tracked manifests or repair stale egress.
    shutil.copyfile(source / manifest.name, manifest)
    stamp_manifest(manifest, specs)
    first = manifest.read_bytes()
    shutil.copyfile(source / manifest.name, manifest)
    stamp_manifest(manifest, list(reversed(specs)))
    if manifest.read_bytes() != first:
        raise ValueError("nondeterministic native manifest")
    verify_manifest_targets(manifest, specs)
    verify_manifest_egress(manifest, SITES)
    stamped = read_manifest(manifest)
    if stamped["plugin_id"] != f"org.exlany.{name}":
        raise ValueError("incorrect plugin identity")
    provides = stamped.get("provides")
    if (
        not isinstance(provides, list)
        or len(provides) != 1
        or not isinstance(provides[0], dict)
        or provides[0].get("id") != "media.subscription-backend@1"
        or provides[0].get("input_schema") != "schemas/subscription-backend.input.schema.json"
        or provides[0].get("output_schema") != "schemas/subscription-backend.output.schema.json"
        or stamped.get("config_schema") != "schemas/config.schema.json"
        or stamped.get("metadata", {}).get("icon", {}).get("path") != "assets/icon.svg"
    ):
        raise ValueError("manifest references unexpected package resources")

    files = {path: source / path for path in COMMON_FILES}
    files[manifest.name] = manifest
    if name == PACKAGES[0]:
        files["sites.v1.json"] = SITES
        files["schemas/sites.v1.schema.json"] = source / "schemas/sites.v1.schema.json"
    for os, arch, binary in specs:
        files[canonical_entry_path(os, arch)] = binary

    archive = work / f"{name}.zip"
    with ZipFile(archive, "w") as bundle:
        for member, path in sorted(files.items()):
            if path.is_symlink() or not path.is_file():
                raise ValueError(f"missing or linked package file {member}")
            # Fixed timestamps, paths and modes independent of runner and checkout.
            info = ZipInfo(member, date_time=(1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = (stat.S_IFREG | (0o755 if member.startswith("bin/") else 0o644)) << 16
            with path.open("rb") as src, bundle.open(info, "w") as dst:
                shutil.copyfileobj(src, dst)

    with ZipFile(archive) as bundle:
        if bundle.read(manifest.name) != first or bundle.testzip() is not None:
            raise ValueError("archive integrity check failed")
        for target in stamped["runtime"]["targets"]:
            data = bundle.read(target["entry"])
            if len(data) != target["byte_length"] or hashlib.sha256(data).hexdigest() != target["sha256"]:
                raise ValueError("packaged binary does not match the stamped manifest")
    return archive


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", type=Path, required=True, help="Downloaded bin-* directories")
    parser.add_argument("--output", type=Path, required=True, help="New directory for verified ZIPs")
    args = parser.parse_args()
    specs = verify_inputs(args.inputs)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    if args.output.exists() or args.output.is_symlink():
        raise ValueError("output directory already exists")
    with TemporaryDirectory(dir=args.output.parent) as temp:
        work = Path(temp)
        archives = [build_archive(name, specs, work) for name in PACKAGES]
        release = work / "release"
        release.mkdir()
        checksums = []
        for archive in archives:
            with archive.open("rb") as src:
                digest = hashlib.file_digest(src, "sha256").hexdigest()
            checksums.append(f"{digest}  {archive.name}\n")
            archive.rename(release / archive.name)
        (release / "SHA256SUMS").write_bytes("".join(checksums).encode("ascii"))
        release.rename(args.output)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(1) from None
