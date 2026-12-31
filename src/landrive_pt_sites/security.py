"""Security, SSRF domain validation, credential stripping, regex safety, and YAML guards.

Enforces fail-closed boundaries aligned with LanDrive Plugin Manifest v1 zero-trust rules.
"""

from __future__ import annotations

from collections.abc import Iterator
import ipaddress
from pathlib import Path
import re
import subprocess
from typing import Any
from urllib.parse import parse_qsl, unquote, urlencode, urlsplit, urlunsplit
import warnings

import yaml

MAX_INPUT_FILE_BYTES = 256 * 1024
MAX_RULE_PATTERN_BYTES = 512
MAX_FILTER_ARG_BYTES = 256
MAX_REGEX_BYTES = 512

CREDENTIAL_KEYS: frozenset[str] = frozenset({
    "cookie",
    "cookies",
    "apikey",
    "api_key",
    "passkey",
    "rsskey",
    "authkey",
    "torrent_pass",
    "token",
    "authorization",
    "password",
    "ua",
    "user_agent",
    "sign",
    "sig",
    "secret",
})

RUNTIME_USER_CONFIG_KEYS: frozenset[str] = frozenset({
    "proxy",
    "pri",
    "is_active",
    "render",
    "note",
    "filter",
    "downloader",
})

SENSITIVE_QUERY_KEYS: frozenset[str] = frozenset({
    "passkey",
    "rsskey",
    "authkey",
    "torrent_pass",
    "apikey",
    "api_key",
    "token",
    "sign",
    "sig",
    "exp",
    "cookie",
    "secret",
    "password",
    "authorization",
})

# Forbidden internal/darknet TLDs for public egress domain validation
FORBIDDEN_TLDS: frozenset[str] = frozenset({
    "localhost",
    "local",
    "localdomain",
    "internal",
    "intranet",
    "corp",
    "private",
    "arpa",
    "lan",
    "home",
    "onion",
    "i2p",
    "alt",
    "test",
})

# .invalid is reserved for offline synthetic test fixtures only (rejected in production packs)
TEST_ONLY_TLDS: frozenset[str] = frozenset({"invalid"})

# PCRE features unsupported by Rust linear-time `regex` crate or prone to ReDoS
UNSAFE_REGEX_RE = re.compile(
    r"\(\?[=!<>]"  # lookahead / lookbehind / atomic group (?>...)
    r"|(?<!\\)(?:\\\\)*\\Z"  # Python-only \Z end anchor (Rust regex uses \z)
    r"|\\[1-9]"  # numeric backreference
    r"|\(\?P=[A-Za-z_][A-Za-z0-9_]*\)"  # Python named backreference
    r"|\(\?\("  # conditional regex
    r"|\(\?(?:R|0)\)"  # recursive regex
    r"|\([^)]*[+*][^)]*\)[+*]"  # nested quantifiers
)

# Encoded external brand token guard (zero-literal repository redline enforcement)
_FORBIDDEN_EXTERNAL_BRAND_RE = re.compile(
    r"(?:"
    + bytes.fromhex("6d6f766965").decode("ascii")
    + r"[\s._-]*"
    + bytes.fromhex("70696c6f74").decode("ascii")
    + r"|"
    + bytes.fromhex("6e6173").decode("ascii")
    + r"[\s._-]*"
    + bytes.fromhex("746f6f6c").decode("ascii")
    + r"|"
    + bytes.fromhex("6d61726d6f74").decode("ascii")
    + r"|"
    + bytes.fromhex("6879737465726961").decode("ascii")
    + r"|(?<![a-z0-9])"
    + bytes.fromhex("626d68").decode("ascii")
    + r"(?![a-z0-9])"
    + r")",
    re.IGNORECASE,
)

# Zero-literal internal design-doc / tracking-ID reference guard for public plugin repositories
_INTERNAL_DOC_REF_RE = re.compile(
    r"(?:"
    r"(?<![A-Za-z0-9])"
    + bytes.fromhex("616472").decode("ascii")
    + r"(?:-[A-Za-z0-9]*|[_ ]?\d+)(?![A-Za-z0-9])"
    r"|(?<![A-Za-z0-9])"
    + bytes.fromhex("6974656d").decode("ascii")
    + r"[\s_-]*\d+(?![A-Za-z0-9])"
    r")",
    re.IGNORECASE,
)

# Zero-literal personal privacy & local test-environment leak guards
_LOCAL_WORKSTATION_PATH_RE = re.compile(
    r"(?:"
    r"(?<![A-Za-z0-9_])[A-Za-z]:\\(?:[A-Za-z0-9_. -]+\\|[A-Za-z0-9_.-]{2,})"
    r"|(?<![A-Za-z0-9_])[A-Za-z]:/(?:[A-Za-z0-9_.-]+/|[A-Za-z0-9_.-]{2,})"
    r"|(?<![A-Za-z0-9_])/(?:Users|home)/[A-Za-z0-9._-]+/"
    r"|(?<![A-Za-z0-9_])/mnt/[a-z]/[A-Za-z0-9._-]+"
    r"|(?i:\\\\"
    + bytes.fromhex("77736c").decode("ascii")
    + r"(?:\$|\.localhost)\\)"
    r")"
)

_PRIVATE_LAN_V4 = r"(?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}"

_LOCAL_TEST_ENV_LEAK_RE = re.compile(
    r"(?:"
    rf"(?<![0-9.]){_PRIVATE_LAN_V4}(?![0-9.])|"
    r"(?<![0-9.])"
    + bytes.fromhex("31305c2e305c2e305c2e").decode("ascii")
    + r"|(?<![0-9.])"
    + bytes.fromhex("3139325c2e3136385c2e").decode("ascii")
    + r"|"
    + bytes.fromhex("696d6d6f7274616c777274").decode("ascii")
    + r")",
    re.IGNORECASE,
)

_KEY_EXT_ALT = "|".join(
    bytes.fromhex(h).decode("ascii")
    for h in ("70656d", "6b6579", "70706b", "703132", "706678", "6a6b73", "6b646278")
)
_SSH_DIR_TOKEN = bytes.fromhex("737368").decode("ascii")
_SSH_KEY_NAME_RE_PART = (
    bytes.fromhex("69645f").decode("ascii")
    + r"(?:"
    + "|".join(
        bytes.fromhex(h).decode("ascii")
        for h in ("727361", "65643235353139", "6563647361", "647361")
    )
    + r")(?:\."
    + bytes.fromhex("707562").decode("ascii")
    + r")?"
)

_PRIVATE_KEY_PATH_RE = re.compile(
    r"(?:"
    r"(?:\."
    + _SSH_DIR_TOKEN
    + r"[/\\]|[/\\]\."
    + _SSH_DIR_TOKEN
    + r"(?![A-Za-z0-9_-]))"
    r"|(?<![A-Za-z0-9_])"
    + _SSH_KEY_NAME_RE_PART
    + r"(?![A-Za-z0-9_])"
    r"|(?:~|[/\\])[A-Za-z0-9._~/-]*[A-Za-z0-9._-]\.(?:"
    + _KEY_EXT_ALT
    + r")(?![A-Za-z0-9_])"
    r"|(?<![A-Za-z0-9_])(?:privkey|private[_-]?key|secret[_-]?key|tls|ssl|server|client|host|deploy)\.(?:"
    + _KEY_EXT_ALT
    + r")(?![A-Za-z0-9_])"
    r")",
    re.IGNORECASE,
)

_PRIVATE_KEY_MATERIAL_RE = re.compile(
    r"-----"
    + bytes.fromhex("424547494e").decode("ascii")
    + r"\s+(?:[A-Z0-9 ]+\s+)?"
    + bytes.fromhex("50524956415445").decode("ascii")
    + r"\s+"
    + bytes.fromhex("4b4559").decode("ascii")
    + r"-----"
)

_REPO_PRIVACY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("local_workstation_path", _LOCAL_WORKSTATION_PATH_RE),
    ("local_test_env_leak", _LOCAL_TEST_ENV_LEAK_RE),
    ("private_key_path", _PRIVATE_KEY_PATH_RE),
    ("private_key_material", _PRIVATE_KEY_MATERIAL_RE),
)

_REPO_PRIVACY_PATH_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "local_test_env_leak",
        re.compile(bytes.fromhex("696d6d6f7274616c777274").decode("ascii"), re.IGNORECASE),
    ),
    (
        "private_key_path",
        re.compile(
            r"(?:"
            r"(?:^|/)\."
            + _SSH_DIR_TOKEN
            + r"(?:/|$)"
            r"|(?:^|/)"
            + _SSH_KEY_NAME_RE_PART
            + r"$"
            r"|\.(?:"
            + _KEY_EXT_ALT
            + r")$"
            r")",
            re.IGNORECASE,
        ),
    ),
)

# Hardcoded user secret guard for repository-wide static scans
_REPO_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "hardcoded_credential_assignment",
        re.compile(
            r"(?i)(?:cookie|passkey|torrent_pass|apikey|api_key|token|secret|sig)\s*[:=]\s*['\"][A-Za-z0-9._-]{20,}['\"]"
        ),
    ),
    (
        "hardcoded_bearer_header",
        re.compile(r"(?i)authorization:\s*bearer\s+[A-Za-z0-9._-]{16,}"),
    ),
)

_REPO_SCAN_IGNORED_DIRS: frozenset[str] = frozenset({
    ".git",
    ".venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".cache",
    "upstream-cache",
    "local-exports",
    "target",
    "dist",
    "build",
})

_REPO_SCAN_TEXT_SUFFIXES: frozenset[str] = frozenset({
    ".py",
    ".rs",
    ".json",
    ".yml",
    ".yaml",
    ".md",
    ".toml",
    ".txt",
    ".sh",
    ".ps1",
    ".svg",
    ".lock",
    ".cfg",
    ".conf",
    ".ini",
    ".xml",
    ".csv",
})

# Credential literal detector with identifier-boundary matching
_CREDENTIAL_PREFIXES = (
    "passkey=",
    "rsskey=",
    "authkey=",
    "torrent_pass=",
    "apikey=",
    "api_key=",
    "cookie=",
    "token=",
    "password=",
    "sign=",
    "sig=",
    "secret=",
    "authorization=",
    "bearer ",
)

_REDLINE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "forbidden_external_brand",
        _FORBIDDEN_EXTERNAL_BRAND_RE,
    ),
    (
        "internal_doc_ref",
        _INTERNAL_DOC_REF_RE,
    ),
    (
        "local_workstation_path",
        _LOCAL_WORKSTATION_PATH_RE,
    ),
    (
        "local_test_env_leak",
        _LOCAL_TEST_ENV_LEAK_RE,
    ),
    (
        "private_key_path",
        _PRIVATE_KEY_PATH_RE,
    ),
    (
        "private_key_material",
        _PRIVATE_KEY_MATERIAL_RE,
    ),
    (
        "private_ip_literal",
        re.compile(
            r"(?<![0-9.])(?:0\.\d{1,3}\.\d{1,3}\.\d{1,3}"
            r"|127\.\d{1,3}\.\d{1,3}\.\d{1,3}"
            rf"|{_PRIVATE_LAN_V4}"
            r"|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}"
            r"|169\.254\.\d{1,3}\.\d{1,3})(?![0-9.])"
            r"|(?<![0-9a-fA-F:])(?:::1|\[::1\]|f[cd][0-9a-fA-F]{2}:[0-9a-fA-F:]+|fe[89abAB][0-9a-fA-F]:[0-9a-fA-F:]+)(?![0-9a-fA-F:])"
        ),
    ),
    (
        "private_domain_suffix",
        re.compile(
            r"(?i)(?:(?<=[a-z0-9-])\.(?:localhost|local|localdomain|internal|arpa|lan|intranet|home|i2p|onion)(?![a-z0-9-])"
            r"|(?<![a-z0-9-])localhost(?![a-z0-9-]))"
        ),
    ),
    (
        "credential_literal",
        re.compile(
            r"(?<![a-z0-9_])(?:passkey|rsskey|authkey|torrent_pass|apikey|api_key|cookie|token|password|sign|sig|secret|authorization)\s*=\s*(?!\{[a-z0-9_]+\})[^\s&\"';]+"
            r"|(?<![a-z0-9_])bearer\s+[A-Za-z0-9._-]{8,}"
            r"|(?<![a-z0-9_])sid=[A-Za-z0-9]{8,}",
            re.IGNORECASE,
        ),
    ),
)


class SecurityRejectionError(ValueError):
    """Raised when an input violates a non-negotiable security or SSRF invariant."""


class NoAliasSafeLoader(yaml.SafeLoader):
    """YAML SafeLoader subclass rejecting YAML aliases to prevent Billion Laughs bombs."""

    def compose_node(self, parent: Any, index: Any) -> Any:
        if self.check_event(yaml.AliasEvent):
            raise SecurityRejectionError("YAML aliases are forbidden")
        return super().compose_node(parent, index)


def safe_load_yaml(text: str) -> Any:
    """Loads YAML with alias bombs and custom tags disabled."""
    if len(text.encode("utf-8")) > MAX_INPUT_FILE_BYTES:
        raise SecurityRejectionError(f"YAML input exceeds {MAX_INPUT_FILE_BYTES} byte limit")
    return yaml.load(text, Loader=NoAliasSafeLoader)


def has_control_chars(value: str) -> bool:
    return any(ord(c) < 32 or ord(c) == 127 for c in value)


def is_credential_param_name(name: str) -> bool:
    return name.strip().lower() in CREDENTIAL_KEYS


def contains_forbidden_external_brand(value: str) -> bool:
    """Returns True if `value` contains a disallowed third-party brand identifier."""
    return bool(_FORBIDDEN_EXTERNAL_BRAND_RE.search(value))


def contains_credential_literal(value: str) -> bool:
    """Detects hardcoded credential key=value or bearer tokens with identifier-boundary matching."""
    lower = value.lower()
    for key in _CREDENTIAL_PREFIXES:
        pos = 0
        while True:
            idx = lower.find(key, pos)
            if idx < 0:
                break
            if idx > 0 and (lower[idx - 1].isalnum() or lower[idx - 1] == "_"):
                pos = idx + len(key)
                continue
            tail = lower[idx + len(key) :]
            val = re.split(r"[&;\s]", tail, maxsplit=1)[0]
            if val and not (val.startswith("{") and val.endswith("}")):
                return True
            pos = idx + len(key)
    return False


def _walk_json_strings(obj: Any) -> list[str]:
    out: list[str] = []
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, list):
        for item in obj:
            out.extend(_walk_json_strings(item))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str):
                out.append(k)
            out.extend(_walk_json_strings(v))
    return out


def scan_output_redlines(text: str, *, parsed_obj: Any | None = None) -> list[str]:
    """Scans serialized output and decoded JSON string values for leaked paths, IPs, brands, or credentials."""
    hits: set[str] = set()
    if parsed_obj is not None:
        strings = _walk_json_strings(parsed_obj)
        for label, pattern in _REDLINE_PATTERNS:
            if any(pattern.search(s) for s in strings):
                hits.add(label)
    else:
        for label, pattern in _REDLINE_PATTERNS:
            if pattern.search(text):
                hits.add(label)
    return sorted(hits)


def _repository_paths(root: Path) -> Iterator[Path]:
    # Prune before walking. Cross builds can contain many thousands of files.
    for directory, folders, files in root.walk():
        folders[:] = sorted(name for name in folders if name not in _REPO_SCAN_IGNORED_DIRS)
        for name in sorted([*folders, *files]):
            if name not in _REPO_SCAN_IGNORED_DIRS:
                yield directory / name


def scan_repository_redlines(
    repo_root: Path,
    *,
    check_git_commits: bool = False,
) -> list[str]:
    """Scans repository file paths, text contents, and optional git commit messages for redline violations."""
    violations: list[str] = []
    root = repo_root.resolve()
    for path in _repository_paths(root):
        rel = path.relative_to(root)
        rel_posix = rel.as_posix()
        if _FORBIDDEN_EXTERNAL_BRAND_RE.search(rel_posix):
            violations.append(f"forbidden_external_brand:path:{rel_posix}")
        if _INTERNAL_DOC_REF_RE.search(rel_posix):
            violations.append(f"internal_doc_ref:path:{rel_posix}")
        for label, pat in _REPO_PRIVACY_PATH_PATTERNS:
            if pat.search(rel_posix):
                violations.append(f"{label}:path:{rel_posix}")
        if path.is_symlink():
            violations.append(f"symlink:path:{rel_posix}")
            continue
        if not path.is_file():
            continue
        if path.suffix.lower() not in _REPO_SCAN_TEXT_SUFFIXES and path.name not in ("LICENSE", ".gitignore"):
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        for line_no, line in enumerate(text.splitlines(), start=1):
            if _FORBIDDEN_EXTERNAL_BRAND_RE.search(line):
                violations.append(f"forbidden_external_brand:content:{rel_posix}:{line_no}")
            if _INTERNAL_DOC_REF_RE.search(line):
                violations.append(f"internal_doc_ref:content:{rel_posix}:{line_no}")
            for label, pat in _REPO_PRIVACY_PATTERNS:
                if pat.search(line):
                    violations.append(f"{label}:content:{rel_posix}:{line_no}")
            for label, pat in _REPO_SECRET_PATTERNS:
                if pat.search(line):
                    violations.append(f"{label}:content:{rel_posix}:{line_no}")

    if check_git_commits:
        if not (root / ".git").exists():
            return [*violations, "git_history:missing"]
        proc = subprocess.run(
            ["git", "-C", str(root), "log", "--all", "-z", "--format=%H %B"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        if proc.returncode or not proc.stdout:
            return [*violations, "git_history:unavailable"]
        for record in proc.stdout.split("\0"):
            if not record:
                continue
            commit, _, msg = record.partition(" ")
            sha = commit[:12]
            if _FORBIDDEN_EXTERNAL_BRAND_RE.search(msg):
                violations.append(f"forbidden_external_brand:git_commit:{sha}")
            if _INTERNAL_DOC_REF_RE.search(msg):
                violations.append(f"internal_doc_ref:git_commit:{sha}")
            for label, pat in (*_REPO_PRIVACY_PATTERNS, *_REPO_SECRET_PATTERNS):
                if pat.search(msg):
                    violations.append(f"{label}:git_commit:{sha}")
    return violations


def normalize_public_domain(raw: Any, *, allow_test_invalid: bool = False) -> str:
    """Normalizes an HTTPS URL or bare public DNS name to a lowercase public domain.

    Enforces strict HTTPS-only, port-443-only, credential-free, public DNS TLD rules.
    """
    if not isinstance(raw, str):
        raise SecurityRejectionError("domain must be a string")
    trimmed = raw.strip()
    if not trimmed or len(trimmed) > 256 or has_control_chars(trimmed):
        raise SecurityRejectionError("domain is empty, oversized, or contains control characters")
    if contains_credential_literal(trimmed):
        raise SecurityRejectionError("credential literal detected in domain")

    if "://" in trimmed:
        try:
            parsed = urlsplit(trimmed)
            port = parsed.port
        except ValueError as exc:
            raise SecurityRejectionError(f"malformed URL '{trimmed}': {exc}") from exc
        if parsed.scheme.lower() != "https":
            raise SecurityRejectionError(f"non-HTTPS origin rejected: {parsed.scheme}://")
        if parsed.username or parsed.password:
            raise SecurityRejectionError("userinfo credentials in domain origin are forbidden")
        if port not in (None, 443):
            raise SecurityRejectionError(f"non-443 port rejected: {port}")
        authority = parsed.netloc
        domain = authority.split(":", 1)[0].lower()
    else:
        if any(ch in trimmed for ch in "/?@:"):
            raise SecurityRejectionError("bare domain cannot include path, query, port, or credentials")
        domain = trimmed.lower()

    # Convert IDN domains to ASCII punycode if non-ASCII
    if not domain.isascii():
        try:
            domain = domain.encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise SecurityRejectionError(f"invalid IDN domain '{domain}'") from exc

    # Reject IP literals (IPv4 / IPv6)
    try:
        ipaddress.ip_address(domain)
    except ValueError:
        pass
    else:
        raise SecurityRejectionError(f"IP literal forbidden as site domain: '{domain}'")

    if (
        not domain
        or len(domain) > 253
        or domain.startswith(".")
        or domain.endswith(".")
        or not all(c.isascii() and (c.isalnum() or c in ".-") for c in domain)
    ):
        raise SecurityRejectionError(f"invalid DNS domain '{domain}'")

    labels = domain.split(".")
    if len(labels) < 2 or any(
        not lbl or len(lbl) > 63 or lbl.startswith("-") or lbl.endswith("-")
        for lbl in labels
    ):
        raise SecurityRejectionError(f"invalid DNS labels in '{domain}'")

    tld = labels[-1]
    valid_tld = (len(tld) >= 2 and tld.isascii() and tld.isalpha()) or (
        len(tld) >= 5 and tld.startswith("xn--") and tld[4:].isascii() and tld[4:].isalnum()
    )
    if not valid_tld:
        raise SecurityRejectionError(f"invalid or numeric/hex-IP TLD in '{domain}'")
    if tld in FORBIDDEN_TLDS or any(lbl in ("onion", "i2p", "localhost") for lbl in labels[:-1]):
        raise SecurityRejectionError(f"forbidden internal/darknet domain label in '{domain}'")
    if not allow_test_invalid and tld in TEST_ONLY_TLDS:
        raise SecurityRejectionError(f"reserved test-only TLD '.{tld}' rejected in production pack")
    return domain


def sanitize_relative_path(raw: str, redacted_counter: list[int] | None = None) -> str:
    """Validates a relative rule path and strips sensitive query parameters."""
    trimmed = raw.strip()
    if not trimmed or len(trimmed) > 512 or "://" in trimmed or trimmed.startswith("//") or "\\" in trimmed:
        raise SecurityRejectionError(f"invalid relative rule path '{trimmed}'")
    if has_control_chars(trimmed):
        raise SecurityRejectionError("relative rule path contains control characters")
    try:
        parts = urlsplit(trimmed)
    except ValueError as exc:
        raise SecurityRejectionError(f"malformed relative rule path '{trimmed}': {exc}") from exc
    decoded = parts.path
    for _ in range(2):
        if (
            "\\" in decoded
            or "://" in decoded
            or decoded.startswith("//")
            or has_control_chars(decoded)
            or any(seg in (".", "..") for seg in decoded.split("/"))
        ):
            raise SecurityRejectionError(f"path traversal in rule path '{trimmed}'")
        next_decoded = unquote(decoded)
        if next_decoded == decoded:
            break
        decoded = next_decoded
    if (
        "\\" in decoded
        or "://" in decoded
        or decoded.startswith("//")
        or has_control_chars(decoded)
        or any(seg in (".", "..") for seg in decoded.split("/"))
    ):
        raise SecurityRejectionError(f"path traversal in rule path '{trimmed}'")
    if parts.query:
        clean_pairs: list[tuple[str, str]] = []
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k.lower() in SENSITIVE_QUERY_KEYS or contains_credential_literal(f"{k}={v}"):
                if redacted_counter is not None:
                    redacted_counter[0] += 1
                continue
            clean_pairs.append((k, v))
        rebuilt = urlunsplit(("", "", parts.path, urlencode(clean_pairs, safe="{}"), ""))
    else:
        rebuilt = parts.path
    if not rebuilt:
        rebuilt = "/"
    if len(rebuilt) > 512 or "\\" in rebuilt or contains_credential_literal(rebuilt):
        raise SecurityRejectionError(f"relative path failed security check: '{rebuilt}'")
    return rebuilt


_UNBRACED_UNICODE_RE = re.compile(r"(?<!\\)\\u([0-9a-fA-F]{4})")
_BRACE_QUANT_RE = re.compile(r"\{(\d+)(?:,(\d*))?\}")
MAX_REGEX_QUANTIFIER_BOUND = 256
MAX_REGEX_TOTAL_REPETITIONS = 1000


def _parse_quantifier(pattern: str, pos: int) -> tuple[int, bool, int] | None:
    """Parses a regex quantifier at `pos`, returning `(end_pos, is_repeating, bound_cost)`.

    `is_repeating` is True when the quantifier can repeat an atom >= 2 times (`*`, `+`, `{m,}`, `{m,n}` with n>=2).
    """
    n = len(pattern)
    if pos >= n:
        return None
    ch = pattern[pos]
    if ch in ("*", "+"):
        end = pos + 1
        if end < n and pattern[end] == "?":
            end += 1
        return end, True, 0
    if ch == "?":
        end = pos + 1
        if end < n and pattern[end] == "?":
            end += 1
        return end, False, 0
    if ch == "{":
        m = _BRACE_QUANT_RE.match(pattern, pos)
        if m:
            low = int(m.group(1))
            high_str = m.group(2)
            end = m.end()
            if end < n and pattern[end] == "?":
                end += 1
            if high_str is None:
                high = low
                is_rep = low >= 2
                cost = low
            elif high_str == "":
                high = low
                is_rep = True
                cost = low
            else:
                high = int(high_str)
                is_rep = high >= 2
                cost = max(low, high)
            return end, is_rep, cost
    return None


def _branches_overlap(branches: list[str]) -> bool:
    """Returns True if alternation branches can ambiguously overlap (e.g. `a|aa`, `a|a`, `|a`)."""
    if len(branches) < 2:
        return False
    seen_starts: set[str] = set()
    for raw_br in branches:
        br = raw_br.strip()
        if not br:
            return True
        # Only allow clearly disjoint literal starts inside a repeated choice.
        if br[0] in (".", "(", "[", "\\"):
            return True
        # Inline case-insensitive flags may apply to this choice or its parent.
        start = br[0].casefold()
        if start in seen_starts:
            return True
        seen_starts.add(start)
    return False


def _check_regex_structure(pattern: str) -> tuple[bool, str | None]:
    """Static structural guard against nested quantifiers, overlapping quantified alternations, and huge bounds."""
    n = len(pattern)
    i = 0
    total_rep_cost = 0
    # Stack frame: [has_repeat, branches_text_list, cur_branch_chars, atom_quantified, atom_inner_repeat, atom_overlap_alt]
    stack: list[dict[str, Any]] = [
        {
            "has_repeat": False,
            "branches": [],
            "cur_branch": [],
            "atom_quantified": False,
            "atom_inner_repeat": False,
            "atom_overlap_alt": False,
        }
    ]

    while i < n:
        ch = pattern[i]
        frame = stack[-1]

        # Escape sequence
        if ch == "\\":
            start = i
            i += 2 if i + 1 < n else 1
            frame["cur_branch"].append(pattern[start:i])
            frame["atom_quantified"] = False
            frame["atom_inner_repeat"] = False
            frame["atom_overlap_alt"] = False
            continue

        # Character class [...]
        if ch == "[":
            start = i
            i += 1
            if i < n and pattern[i] == "^":
                i += 1
            if i < n and pattern[i] == "]":
                i += 1
            while i < n and pattern[i] != "]":
                if pattern[i] == "\\" and i + 1 < n:
                    i += 2
                else:
                    i += 1
            if i < n and pattern[i] == "]":
                i += 1
            frame["cur_branch"].append(pattern[start:i])
            frame["atom_quantified"] = False
            frame["atom_inner_repeat"] = False
            frame["atom_overlap_alt"] = False
            continue

        # Group open
        if ch == "(":
            # Skip group prefix like (?:, (?i:, (?P<name>
            j = i + 1
            if j < n and pattern[j] == "?":
                j += 1
                if j < n and pattern[j] == ":":
                    j += 1
                elif j < n and pattern[j] == "P" and j + 1 < n and pattern[j + 1] == "<":
                    gt = pattern.find(">", j + 2)
                    if gt >= 0:
                        j = gt + 1
                else:
                    while j < n and pattern[j] in "aiLmsux-":
                        j += 1
                    if j < n and pattern[j] == ")":
                        # Standalone inline flag like (?i)
                        i = j + 1
                        continue
                    if j < n and pattern[j] == ":":
                        j += 1
            stack.append({
                "has_repeat": False,
                "branches": [],
                "cur_branch": [],
                "atom_quantified": False,
                "atom_inner_repeat": False,
                "atom_overlap_alt": False,
                "open_pos": i,
            })
            i = j
            continue

        # Group close
        if ch == ")":
            if len(stack) > 1:
                popped = stack.pop()
                popped["branches"].append("".join(popped["cur_branch"]))
                overlap = _branches_overlap(popped["branches"])
                parent = stack[-1]
                parent["cur_branch"].append(pattern[popped["open_pos"] : i + 1])
                if popped["has_repeat"] or overlap:
                    parent["has_repeat"] = True
                parent["atom_quantified"] = False
                parent["atom_inner_repeat"] = popped["has_repeat"]
                parent["atom_overlap_alt"] = overlap
            i += 1
            continue

        # Alternation
        if ch == "|":
            frame["branches"].append("".join(frame["cur_branch"]))
            frame["cur_branch"] = []
            frame["atom_quantified"] = False
            frame["atom_inner_repeat"] = False
            frame["atom_overlap_alt"] = False
            i += 1
            continue

        # Quantifier
        if pattern.startswith("{,", i):
            return False, "regex quantifier requires a lower bound"
        q = _parse_quantifier(pattern, i)
        if q is not None:
            end_pos, is_rep, bound_cost = q
            if bound_cost > MAX_REGEX_QUANTIFIER_BOUND:
                return False, f"regex quantifier bound {bound_cost} exceeds {MAX_REGEX_QUANTIFIER_BOUND}"
            total_rep_cost += bound_cost
            if total_rep_cost > MAX_REGEX_TOTAL_REPETITIONS:
                return False, f"regex total repetition budget exceeds {MAX_REGEX_TOTAL_REPETITIONS}"
            if frame["atom_quantified"]:
                return False, "regex uses chained quantifiers"
            if is_rep and frame["atom_inner_repeat"]:
                return False, "regex uses nested quantifiers"
            if is_rep and frame["atom_overlap_alt"]:
                return False, "regex uses overlapping alternation under quantifier"
            branch = frame["cur_branch"]
            repeat = pattern[i:end_pos]
            unbounded = ("*", "+", "*?", "+?", ",}", ",}?")
            if repeat.endswith(unbounded) and len(branch) >= 3 and branch[-2].endswith(unbounded):
                if branch[-3] == branch[-1] or "." in (branch[-3], branch[-1]):
                    return False, "regex uses overlapping adjacent repetitions"
            branch.append(repeat)
            frame["atom_quantified"] = True
            # An optional atom can also make a repeated outer group ambiguous.
            frame["has_repeat"] = True
            i = end_pos
            continue

        # Ordinary literal character
        frame["cur_branch"].append(ch)
        frame["atom_quantified"] = False
        frame["atom_inner_repeat"] = False
        frame["atom_overlap_alt"] = False
        i += 1

    return True, None


def normalize_rust_regex(pattern: str) -> str:
    """Normalizes Cardigann/PCRE regex escapes into syntax valid in both Rust `regex` and Python `re`.

    Converts unbraced `\\uXXXX` (which Rust `regex` rejects unless written `\\u{XXXX}`) into
    the literal UTF-8 character for non-control Unicode code points (`>= 0x20` and `!= 0x7f`).
    """
    def _replace_u(match: re.Match[str]) -> str:
        code = int(match.group(1), 16)
        if code >= 0x20 and code != 0x7F:
            return chr(code)
        return match.group(0)

    return _UNBRACED_UNICODE_RE.sub(_replace_u, pattern)


def is_linear_safe_regex(pattern: str, *, group: int = 0) -> tuple[bool, str | None]:
    """Checks whether `pattern` is bounded and compatible with Rust linear-time `regex`."""
    if not pattern.strip():
        return False, "empty regex pattern"
    if len(pattern.encode("utf-8")) > MAX_REGEX_BYTES:
        return False, f"regex exceeds {MAX_REGEX_BYTES} bytes"
    if has_control_chars(pattern):
        return False, "regex contains control characters"
    if _UNBRACED_UNICODE_RE.search(pattern):
        return False, "regex uses unbraced \\uXXXX unsupported by Rust regex (normalize first)"
    if UNSAFE_REGEX_RE.search(pattern):
        return False, "regex uses PCRE lookaround, backreference, or nested quantifier"
    if contains_credential_literal(pattern):
        return False, "regex contains credential literal"
    ok_struct, err_struct = _check_regex_structure(pattern)
    if not ok_struct:
        return False, err_struct
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", FutureWarning)
            compiled = re.compile(pattern)
    except (re.error, OverflowError, RecursionError, FutureWarning) as err:
        return False, f"invalid regex syntax: {err}"
    if not 0 <= group <= compiled.groups:
        return False, "regex capture group does not exist"
    return True, None
