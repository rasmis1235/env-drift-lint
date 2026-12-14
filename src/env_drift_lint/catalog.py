"""Rule catalog, default ignored OS/CI variables, and secret pattern heuristics."""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class RuleMeta:
    """Metadata describing an env-drift-lint diagnostic rule."""

    code: str
    severity: str
    summary: str


RULES: dict[str, RuleMeta] = {
    "EDL001": RuleMeta(
        code="EDL001",
        severity="error",
        summary="Required environment variable referenced in code is missing from template",
    ),
    "EDL002": RuleMeta(
        code="EDL002",
        severity="warning",
        summary="Optional environment variable referenced in code is missing from template",
    ),
    "EDL003": RuleMeta(
        code="EDL003",
        severity="warning",
        summary="Variable declared in template is unused in scanned code or workflows",
    ),
    "EDL004": RuleMeta(
        code="EDL004",
        severity="error",
        summary="Template file contains a suspicious literal secret instead of a placeholder",
    ),
    "EDL005": RuleMeta(
        code="EDL005",
        severity="error",
        summary="Duplicate environment variable key declared in template file",
    ),
    "EDL006": RuleMeta(
        code="EDL006",
        severity="warning",
        summary="Workflow or compose environment reference is missing from template",
    ),
}

DEFAULT_IGNORED_KEYS: frozenset[str] = frozenset(
    {
        "APPDATA",
        "CI",
        "COMSPEC",
        "HOME",
        "HOMEDRIVE",
        "HOMEPATH",
        "HOSTNAME",
        "LANG",
        "LC_ALL",
        "LOCALAPPDATA",
        "LOGNAME",
        "OLDPWD",
        "OS",
        "PATH",
        "PATHEXT",
        "PWD",
        "PYTHONPATH",
        "SHELL",
        "SHLVL",
        "SYSTEMROOT",
        "TEMP",
        "TERM",
        "TMP",
        "TMPDIR",
        "TZ",
        "USER",
        "USERNAME",
        "USERPROFILE",
        "VIRTUAL_ENV",
        "WINDIR",
    }
)

DEFAULT_IGNORED_PREFIXES: tuple[str, ...] = (
    "GITHUB_",
    "RUNNER_",
)

TEMPLATE_CANDIDATES: tuple[str, ...] = (
    ".env.example",
    ".env.template",
    ".env.sample",
)

PLACEHOLDER_WORDS: frozenset[str] = frozenset(
    {
        "",
        "change_me",
        "changeme",
        "dummy",
        "example",
        "fake",
        "placeholder",
        "redacted",
        "replace_me",
        "replaceme",
        "sample",
        "secret_here",
        "test",
        "todo",
        "your_key_here",
        "your_token_here",
        "your_value_here",
    }
)

SECRET_PREFIX_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("GitHub token", re.compile(r"^(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}$")),
    ("GitHub fine-grained PAT", re.compile(r"^github_pat_[A-Za-z0-9_]{20,}$")),
    ("OpenAI / Anthropic-style key", re.compile(r"^sk-[A-Za-z0-9_-]{20,}$")),
    ("AWS access key ID", re.compile(r"^AKIA[0-9A-Z]{16}$")),
    ("Slack token", re.compile(r"^xox[baprs]-[A-Za-z0-9-]{10,}$")),
    ("Google API key", re.compile(r"^AIza[0-9A-Za-z_-]{30,}$")),
    ("PEM private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
)

URL_CREDS_PATTERN = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://[^:/@\s]+:[^@\s]{4,}@")


def is_default_ignored_key(key: str) -> bool:
    """Return True if key is a standard OS or GitHub Actions runtime variable."""
    return key in DEFAULT_IGNORED_KEYS or key.startswith(DEFAULT_IGNORED_PREFIXES)


def detect_suspicious_secret(value: str) -> str | None:
    """Return reason string if a template value looks like a real credential."""
    stripped = value.strip()
    if not stripped:
        return None
    lower = stripped.lower()
    if lower in PLACEHOLDER_WORDS:
        return None
    if lower.startswith(("your_", "your-", "<", "${", "example", "changeme", "replace")):
        return None
    for label, pattern in SECRET_PREFIX_PATTERNS:
        if pattern.search(stripped):
            return label
    if URL_CREDS_PATTERN.search(stripped) and not any(
        marker in lower for marker in ("user:pass", "username:password", "changeme", "example", "localhost")
    ):
        return "URI with embedded credentials"
    return None
