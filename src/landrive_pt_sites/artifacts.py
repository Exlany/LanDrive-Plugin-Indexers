"""Shared v1 artifact checks. The target stamper must also run with only the standard library."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

MAX_NATIVE_BINARY_BYTES = 32 * 1024 * 1024
MAX_NATIVE_TARGETS = 8
BINARY_BASENAME = "landrive-plugin-pt-api-adapters"
TargetSpec = tuple[str, str, Path]


class ValidationError(ValueError):
    """Raised when an artifact fails strict validation."""


def read_bounded(path: Path, limit: int) -> bytes:
    """Limit reads before allocating the entire file or decoding JSON."""
    if path.is_symlink() or not path.is_file():
        raise ValidationError(f"{path.name} must be a regular file")
    with path.open("rb") as src:
        data = src.read(limit + 1)
    if len(data) > limit:
        raise ValidationError(f"{path.name} exceeds {limit} bytes")
    return data


def parse_json_object(data: bytes) -> dict[str, Any]:
    """Reject ambiguous JSON at every nesting level, including shadowed IDs."""
    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj = dict(pairs)
        if len(obj) != len(pairs):
            raise ValidationError("duplicate JSON key")
        return obj

    def invalid_constant(_: str) -> None:
        raise ValidationError("invalid JSON number")

    try:
        obj = json.loads(data.decode("utf-8"), object_pairs_hook=unique, parse_constant=invalid_constant)
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValidationError("invalid UTF-8 JSON document") from exc
    if not isinstance(obj, dict):
        raise ValidationError("expected a JSON object")
    return obj


def canonical_entry_path(target_os: str, target_arch: str) -> str:
    if target_os not in ("linux", "windows", "macos") or target_arch not in ("x86_64", "aarch64"):
        raise ValidationError("unsupported native target platform")
    ext = ".exe" if target_os == "windows" else ""
    return f"bin/{target_os}-{target_arch}/{BINARY_BASENAME}{ext}"


def parse_target_spec(raw: str) -> TargetSpec:
    parts = raw.split(":", 2)
    if len(parts) != 3 or not parts[2].strip():
        raise ValidationError("expected --target os:arch:binary_path")
    target_os, target_arch, path = (part.strip() for part in parts)
    canonical_entry_path(target_os, target_arch)
    return target_os, target_arch, Path(path)


def _build_paths() -> set[bytes]:
    """Match native and portable spellings, including wide strings on Windows."""
    roots = {Path.home(), Path.cwd()}
    for key in ("CARGO_HOME", "RUSTUP_HOME", "GITHUB_WORKSPACE", "RUNNER_TEMP"):
        if value := os.environ.get(key):
            roots.add(Path(value).absolute())
    return {
        prefix.encode(encoding)
        for root in roots if root != root.parent
        for prefix in (str(root) + os.sep, root.as_posix() + "/")
        for encoding in ("utf-8", "utf-16-le")
    }


def compute_binary_digest(binary_path: Path) -> tuple[str, int]:
    if binary_path.is_symlink() or not binary_path.is_file():
        raise ValidationError("target binary must be a regular file")
    digest = hashlib.sha256()
    length = 0
    paths = _build_paths()
    overlap = max(map(len, paths), default=1) - 1
    tail = b""
    with binary_path.open("rb") as binary:
        while block := binary.read(256 * 1024):
            length += len(block)
            if length > MAX_NATIVE_BINARY_BYTES:
                raise ValidationError("target binary exceeds the 32 MiB limit")
            window = tail + block
            if any(prefix in window for prefix in paths):
                raise ValidationError("target binary contains a local build path")
            tail = window[-overlap:] if overlap else b""
            digest.update(block)
    if length < 1024:
        raise ValidationError("target binary must contain at least 1024 bytes")
    return digest.hexdigest(), length


def build_targets_list(specs: list[TargetSpec]) -> list[dict[str, Any]]:
    if not 1 <= len(specs) <= MAX_NATIVE_TARGETS:
        raise ValidationError(f"target count must be within 1..={MAX_NATIVE_TARGETS}")
    if len({(os, arch) for os, arch, _ in specs}) != len(specs):
        raise ValidationError("duplicate --target platform")
    entries = []
    for os, arch, path in sorted(specs):
        entry = canonical_entry_path(os, arch)
        digest, length = compute_binary_digest(path)
        entries.append({"os": os, "arch": arch, "entry": entry, "sha256": digest, "byte_length": length})
    return entries


def verify_targets(targets: Any, specs: list[TargetSpec]) -> None:
    """Verify all entries in canonical order, including the absence of stale targets."""
    expected = build_targets_list(specs)
    if not isinstance(targets, list) or not all(isinstance(t, dict) for t in targets):
        raise ValidationError("invalid runtime.targets")
    platforms = [(str(entry.get("os")), str(entry.get("arch"))) for entry in targets]
    if len(set(platforms)) != len(platforms):
        raise ValidationError("duplicate target in runtime.targets")
    if platforms != [(t["os"], t["arch"]) for t in expected]:
        raise ValidationError("target set or order does not match the requested platforms")
    for target, wanted in zip(targets, expected, strict=True):
        if type(target.get("byte_length")) is not int or target["byte_length"] != wanted["byte_length"]:
            raise ValidationError("target byte_length mismatch")
        if target.get("sha256") != wanted["sha256"]:
            raise ValidationError("target sha256 mismatch")
        if target != wanted:
            raise ValidationError("unexpected target entry path or fields")
