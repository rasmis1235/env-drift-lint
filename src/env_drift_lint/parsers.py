"""Parsers for .env templates, Python AST, JS/TS sources, workflows, and Compose YAML."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from pathlib import Path

from env_drift_lint.catalog import detect_suspicious_secret

ENV_KEY_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
TEMPLATE_LINE_PATTERN = re.compile(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$")

GHA_EXPR_PATTERN = re.compile(r"\$\{\{\s*([^}]+?)\s*\}\}")
GHA_SECRET_VAR_PATTERN = re.compile(r"\b(secrets|vars)\.([A-Za-z_][A-Za-z0-9_]*)\b")
COMPOSE_INTERP_PATTERN = re.compile(r"(?<!\$)\$\{([A-Za-z_][A-Za-z0-9_]*)(?:(:?[-?])([^}]*))?\}")

JS_DOT_ENV_PATTERN = re.compile(
    r"\b(?:process|import\.meta)\.env\.([A-Za-z_][A-Za-z0-9_]*)\b"
)
JS_BRACKET_ENV_PATTERN = re.compile(
    r"""\b(?:process|import\.meta)\.env\[\s*(['"])([A-Za-z_][A-Za-z0-9_]*)\1\s*\]"""
)


@dataclass(frozen=True)
class TemplateEntry:
    """Single key declaration in a .env template file."""

    key: str
    line: int
    suspicious_secret: str | None = None


@dataclass(frozen=True)
class TemplateParseResult:
    """Parsed contents of a .env template file."""

    entries: dict[str, TemplateEntry]
    duplicates: list[tuple[str, int, int]]
    suspicious: list[TemplateEntry]


@dataclass(frozen=True)
class EnvReference:
    """A detected environment variable lookup in code or config."""

    key: str
    file_path: Path
    line: int
    required: bool
    source_kind: str  # python | jsts | workflow | compose


def _unquote_env_value(raw: str) -> str:
    val = raw.strip()
    if len(val) >= 2 and val[0] == val[-1] and val[0] in {"'", '"'}:
        return val[1:-1]
    if "#" in val:
        val = val.split("#", 1)[0].strip()
    return val


def parse_template_file(path: Path) -> TemplateParseResult:
    """Parse key declarations from .env.example/.env.template/.env.sample without echoing secrets."""
    text = path.read_text(encoding="utf-8", errors="replace")
    entries: dict[str, TemplateEntry] = {}
    duplicates: list[tuple[str, int, int]] = []
    suspicious: list[TemplateEntry] = []

    for idx, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        match = TEMPLATE_LINE_PATTERN.match(line)
        if not match:
            continue
        key, raw_val = match.group(1), match.group(2)
        val = _unquote_env_value(raw_val)
        secret_reason = detect_suspicious_secret(val)
        entry = TemplateEntry(key=key, line=idx, suspicious_secret=secret_reason)
        if key in entries:
            duplicates.append((key, idx, entries[key].line))
        else:
            entries[key] = entry
        if secret_reason is not None:
            suspicious.append(entry)

    return TemplateParseResult(entries=entries, duplicates=duplicates, suspicious=suspicious)


def _const_str(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        key = node.value.strip()
        if ENV_KEY_PATTERN.match(key):
            return key
    return None


def _is_os_environ(node: ast.AST, os_aliases: set[str], environ_aliases: set[str]) -> bool:
    if isinstance(node, ast.Name) and node.id in environ_aliases:
        return True
    if (
        isinstance(node, ast.Attribute)
        and node.attr == "environ"
        and isinstance(node.value, ast.Name)
        and node.value.id in os_aliases
    ):
        return True
    return False


def _collect_python_aliases(tree: ast.AST) -> tuple[set[str], set[str], set[str]]:
    os_aliases: set[str] = set()
    environ_aliases: set[str] = set()
    getenv_aliases: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "os":
                    os_aliases.add(alias.asname or "os")
        elif isinstance(node, ast.ImportFrom) and node.module == "os":
            for alias in node.names:
                if alias.name == "environ":
                    environ_aliases.add(alias.asname or "environ")
                elif alias.name == "getenv":
                    getenv_aliases.add(alias.asname or "getenv")
    return os_aliases, environ_aliases, getenv_aliases


def parse_python_file(path: Path) -> tuple[list[EnvReference], bool]:
    """Parse Python file via AST for os.environ / os.getenv variable lookups."""
    text = path.read_text(encoding="utf-8", errors="replace")
    try:
        tree = ast.parse(text, filename=str(path))
    except SyntaxError:
        return [], True

    os_aliases, environ_aliases, getenv_aliases = _collect_python_aliases(tree)
    refs: list[EnvReference] = []

    for node in ast.walk(tree):
        # Pattern: "KEY" in os.environ -> optional membership probe
        if isinstance(node, ast.Compare) and len(node.ops) == 1 and isinstance(node.ops[0], (ast.In, ast.NotIn)):
            if len(node.comparators) == 1 and _is_os_environ(node.comparators[0], os_aliases, environ_aliases):
                key = _const_str(node.left)
                if key:
                    refs.append(EnvReference(key=key, file_path=path, line=node.lineno, required=False, source_kind="python"))

        # Pattern: os.environ["KEY"] -> required on Load
        elif isinstance(node, ast.Subscript):
            if _is_os_environ(node.value, os_aliases, environ_aliases) and isinstance(node.ctx, ast.Load):
                key = _const_str(node.slice)
                if key:
                    refs.append(EnvReference(key=key, file_path=path, line=node.lineno, required=True, source_kind="python"))

        # Pattern: os.getenv(...) or os.environ.get/pop/setdefault(...)
        elif isinstance(node, ast.Call):
            is_getenv = (
                isinstance(node.func, ast.Name) and node.func.id in getenv_aliases
            ) or (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "getenv"
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in os_aliases
            )
            is_environ_method = (
                isinstance(node.func, ast.Attribute)
                and node.func.attr in {"get", "pop", "setdefault"}
                and _is_os_environ(node.func.value, os_aliases, environ_aliases)
            )
            if not (is_getenv or is_environ_method):
                continue

            key: str | None = None
            has_default = False
            if node.args:
                key = _const_str(node.args[0])
                if len(node.args) >= 2:
                    has_default = not (isinstance(node.args[1], ast.Constant) and node.args[1].value is None)
            else:
                for kw in node.keywords:
                    if kw.arg == "key":
                        key = _const_str(kw.value)
            if not has_default:
                for kw in node.keywords:
                    if kw.arg == "default":
                        has_default = not (isinstance(kw.value, ast.Constant) and kw.value.value is None)

            if key:
                refs.append(
                    EnvReference(
                        key=key,
                        file_path=path,
                        line=node.lineno,
                        required=not has_default,
                        source_kind="python",
                    )
                )

    return refs, False


def _strip_js_comments_preserve_lines(text: str) -> str:
    """Replace JS/TS comments with spaces while preserving line numbers and strings."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_quote: str | None = None
    in_line_comment = False
    in_block_comment = False

    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""

        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
                out.append("\n")
            else:
                out.append(" ")
            i += 1
            continue

        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                out.extend((" ", " "))
                i += 2
            elif ch == "\n":
                out.append("\n")
                i += 1
            else:
                out.append(" ")
                i += 1
            continue

        if in_quote is not None:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
            i += 1
            continue

        if ch == "/" and nxt == "/":
            in_line_comment = True
            out.extend((" ", " "))
            i += 2
            continue
        if ch == "/" and nxt == "*":
            in_block_comment = True
            out.extend((" ", " "))
            i += 2
            continue
        if ch in {"'", '"', "`"}:
            in_quote = ch
        out.append(ch)
        i += 1

    return "".join(out)


def parse_js_ts_file(path: Path) -> list[EnvReference]:
    """Scan JS/TS source for process.env / import.meta.env references."""
    raw = path.read_text(encoding="utf-8", errors="replace")
    cleaned = _strip_js_comments_preserve_lines(raw)
    refs: list[EnvReference] = []

    for lineno, line in enumerate(cleaned.splitlines(), start=1):
        for pattern, key_group in ((JS_DOT_ENV_PATTERN, 1), (JS_BRACKET_ENV_PATTERN, 2)):
            for match in pattern.finditer(line):
                key = match.group(key_group)
                trailing = line[match.end():].lstrip()
                has_fallback = trailing.startswith(("??", "||"))
                refs.append(
                    EnvReference(
                        key=key,
                        file_path=path,
                        line=lineno,
                        required=not has_fallback,
                        source_kind="jsts",
                    )
                )
    return refs


def parse_workflow_file(path: Path) -> list[EnvReference]:
    """Scan GitHub Actions YAML for ${{ secrets.KEY }} and ${{ vars.KEY }} references."""
    text = path.read_text(encoding="utf-8", errors="replace")
    refs: list[EnvReference] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.lstrip()
        if stripped.startswith("#"):
            continue
        for expr_match in GHA_EXPR_PATTERN.finditer(line):
            expr = expr_match.group(1)
            for ref_match in GHA_SECRET_VAR_PATTERN.finditer(expr):
                key = ref_match.group(2)
                refs.append(
                    EnvReference(
                        key=key,
                        file_path=path,
                        line=lineno,
                        required=True,
                        source_kind="workflow",
                    )
                )
    return refs


def parse_compose_file(path: Path) -> list[EnvReference]:
    """Scan Docker Compose YAML for ${VAR} interpolation references."""
    text = path.read_text(encoding="utf-8", errors="replace")
    refs: list[EnvReference] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.lstrip()
        if stripped.startswith("#"):
            continue
        for match in COMPOSE_INTERP_PATTERN.finditer(line):
            key = match.group(1)
            op = match.group(2) or ""
            has_default = op in {":-", "-"}
            refs.append(
                EnvReference(
                    key=key,
                    file_path=path,
                    line=lineno,
                    required=not has_default,
                    source_kind="compose",
                )
            )
    return refs
