"""Safe, bounded repository file discovery with traversal and symlink guards."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from env_drift_lint.catalog import TEMPLATE_CANDIDATES

SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".tox",
        ".nox",
        "node_modules",
        "dist",
        "build",
        "target",
        ".next",
        ".nuxt",
        "coverage",
    }
)

PYTHON_EXTS: frozenset[str] = frozenset({".py", ".pyi"})
JS_TS_EXTS: frozenset[str] = frozenset({".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts"})
YAML_EXTS: frozenset[str] = frozenset({".yml", ".yaml"})

MAX_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB guard against oversized bundles


@dataclass(frozen=True)
class DiscoveredFiles:
    """Categorized files discovered inside the target project root."""

    root: Path
    template: Path | None
    python_files: list[Path]
    js_ts_files: list[Path]
    workflow_files: list[Path]
    compose_files: list[Path]
    skipped_files: int = 0


def validate_safe_path(raw_path: str | Path, base_dir: Path | None = None) -> Path:
    """Resolve and validate that a user path contains no null bytes or outside traversal."""
    text = str(raw_path)
    if "\x00" in text:
        raise ValueError("Path contains null byte")
    candidate = Path(text)
    if base_dir is not None and not candidate.is_absolute():
        resolved = (base_dir / candidate).resolve()
    else:
        resolved = candidate.resolve()
    if base_dir is not None:
        base_resolved = base_dir.resolve()
        try:
            resolved.relative_to(base_resolved)
        except ValueError as exc:
            raise ValueError(f"Path escapes project root: {raw_path}") from exc
    return resolved


def is_within_root(path: Path, root_resolved: Path) -> bool:
    """Return True if resolved path stays inside root_resolved."""
    try:
        path.resolve().relative_to(root_resolved)
    except (OSError, ValueError):
        return False
    return True


def is_workflow_file(path: Path, root_resolved: Path) -> bool:
    """Return True for .github/workflows/*.yml or *.yaml files."""
    if path.suffix.lower() not in YAML_EXTS:
        return False
    try:
        rel = path.relative_to(root_resolved)
    except ValueError:
        return False
    parts = [part.lower() for part in rel.parts]
    return len(parts) >= 3 and parts[0] == ".github" and parts[1] == "workflows"


def is_compose_file(path: Path) -> bool:
    """Return True for Docker Compose YAML files."""
    name = path.name.lower()
    if path.suffix.lower() not in YAML_EXTS:
        return False
    return name.startswith("docker-compose") or name == "compose.yml" or name == "compose.yaml"


def is_real_dotenv_file(path: Path) -> bool:
    """Return True for secret-bearing .env files that must never be read."""
    name = path.name.lower()
    if name in TEMPLATE_CANDIDATES:
        return False
    return name == ".env" or name.startswith(".env.")


def find_template(root_resolved: Path, template_arg: str | None) -> Path | None:
    """Locate the template file inside root_resolved safely."""
    if template_arg is not None:
        candidate = validate_safe_path(template_arg, base_dir=root_resolved)
        if not candidate.exists():
            raise FileNotFoundError(f"Template file not found: {candidate}")
        if is_real_dotenv_file(candidate):
            raise ValueError("Refusing to scan secret-bearing .env file as template")
        return candidate

    for name in TEMPLATE_CANDIDATES:
        candidate = root_resolved / name
        if candidate.is_file() and not candidate.is_symlink() and is_within_root(candidate, root_resolved):
            return candidate
    return None


def discover_project_files(root: Path, template_arg: str | None = None) -> DiscoveredFiles:
    """Walk root safely and categorize supported source, workflow, and template files."""
    root_resolved = validate_safe_path(root)
    if not root_resolved.exists():
        raise FileNotFoundError(f"Target path does not exist: {root_resolved}")

    if root_resolved.is_file():
        template = find_template(root_resolved.parent, template_arg)
        py_files = [root_resolved] if root_resolved.suffix.lower() in PYTHON_EXTS else []
        js_files = [root_resolved] if root_resolved.suffix.lower() in JS_TS_EXTS else []
        return DiscoveredFiles(
            root=root_resolved.parent,
            template=template,
            python_files=py_files,
            js_ts_files=js_files,
            workflow_files=[],
            compose_files=[],
        )

    template = find_template(root_resolved, template_arg)
    python_files: list[Path] = []
    js_ts_files: list[Path] = []
    workflow_files: list[Path] = []
    compose_files: list[Path] = []
    skipped = 0

    for dirpath, dirnames, filenames in os.walk(root_resolved, followlinks=False):
        current_dir = Path(dirpath)
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in SKIP_DIRS
            and not (current_dir / d).is_symlink()
            and is_within_root(current_dir / d, root_resolved)
        )

        for fname in sorted(filenames):
            fpath = current_dir / fname
            if fpath.is_symlink() or not is_within_root(fpath, root_resolved):
                skipped += 1
                continue
            if is_real_dotenv_file(fpath):
                continue
            try:
                if fpath.stat().st_size > MAX_FILE_BYTES:
                    skipped += 1
                    continue
            except OSError:
                skipped += 1
                continue

            suffix = fpath.suffix.lower()
            if suffix in PYTHON_EXTS:
                python_files.append(fpath)
            elif suffix in JS_TS_EXTS:
                js_ts_files.append(fpath)
            elif is_workflow_file(fpath, root_resolved):
                workflow_files.append(fpath)
            elif is_compose_file(fpath):
                compose_files.append(fpath)

    return DiscoveredFiles(
        root=root_resolved,
        template=template,
        python_files=python_files,
        js_ts_files=js_ts_files,
        workflow_files=workflow_files,
        compose_files=compose_files,
        skipped_files=skipped,
    )
