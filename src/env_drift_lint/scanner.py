"""Core scanner orchestrating template, code, workflow, and compose drift checks."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from env_drift_lint.catalog import RULES, is_default_ignored_key
from env_drift_lint.discover import DiscoveredFiles, discover_project_files
from env_drift_lint.parsers import (
    EnvReference,
    parse_compose_file,
    parse_js_ts_file,
    parse_python_file,
    parse_template_file,
    parse_workflow_file,
)


@dataclass(frozen=True)
class Diagnostic:
    """Single env-drift-lint finding."""

    code: str
    severity: str
    message: str
    file: str
    line: int
    key: str = ""
    suggestion: str = ""


@dataclass
class ScanReport:
    """Aggregated scan output across a project directory."""

    root: Path
    template: Path | None
    files_scanned: int
    syntax_errors: int
    diagnostics: list[Diagnostic] = field(default_factory=list)
    missing_template_keys: list[str] = field(default_factory=list)

    def count_by_severity(self, strict: bool = False) -> tuple[int, int]:
        errors = 0
        warnings = 0
        for item in self.diagnostics:
            sev = "error" if (strict and item.severity == "warning") else item.severity
            if sev == "error":
                errors += 1
            else:
                warnings += 1
        return errors, warnings


def _rel_display(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()


def _should_ignore_key(key: str, ignored_keys: set[str], include_system_vars: bool) -> bool:
    if key in ignored_keys:
        return True
    if not include_system_vars and is_default_ignored_key(key):
        return True
    return False


def scan_project(
    root: Path,
    *,
    template_arg: str | None = None,
    ignored_rules: set[str] | None = None,
    ignored_keys: set[str] | None = None,
    include_system_vars: bool = False,
) -> ScanReport:
    """Scan a repository or single file and produce an env drift report."""
    ignored_rule_set = {r.upper() for r in (ignored_rules or set())}
    ignored_key_set = set(ignored_keys or set())

    discovered: DiscoveredFiles = discover_project_files(root, template_arg=template_arg)
    syntax_errors = 0
    all_refs: list[EnvReference] = []

    for py_file in discovered.python_files:
        refs, had_syntax_err = parse_python_file(py_file)
        if had_syntax_err:
            syntax_errors += 1
        all_refs.extend(refs)

    for js_file in discovered.js_ts_files:
        all_refs.extend(parse_js_ts_file(js_file))

    for wf_file in discovered.workflow_files:
        all_refs.extend(parse_workflow_file(wf_file))

    for compose_file in discovered.compose_files:
        all_refs.extend(parse_compose_file(compose_file))

    files_scanned = (
        len(discovered.python_files)
        + len(discovered.js_ts_files)
        + len(discovered.workflow_files)
        + len(discovered.compose_files)
        + (1 if discovered.template is not None else 0)
    )

    diagnostics: list[Diagnostic] = []
    template_keys: set[str] = set()

    if discovered.template is not None:
        tpl_rel = _rel_display(discovered.template, discovered.root)
        parsed_tpl = parse_template_file(discovered.template)
        template_keys = set(parsed_tpl.entries.keys())

        if "EDL005" not in ignored_rule_set:
            for key, line, first_line in parsed_tpl.duplicates:
                diagnostics.append(
                    Diagnostic(
                        code="EDL005",
                        severity=RULES["EDL005"].severity,
                        message=f"Duplicate environment key '{key}' (first declared on line {first_line}).",
                        file=tpl_rel,
                        line=line,
                        key=key,
                        suggestion=f"Remove duplicate '{key}' declaration.",
                    )
                )

        if "EDL004" not in ignored_rule_set:
            for entry in parsed_tpl.suspicious:
                diagnostics.append(
                    Diagnostic(
                        code="EDL004",
                        severity=RULES["EDL004"].severity,
                        message=f"Template key '{entry.key}' looks like a literal {entry.suspicious_secret}.",
                        file=tpl_rel,
                        line=entry.line,
                        key=entry.key,
                        suggestion=f"Replace value with a safe placeholder like {entry.key}=your_value_here",
                    )
                )

    referenced_keys: set[str] = set()
    missing_keys_ordered: dict[str, EnvReference] = {}

    for ref in all_refs:
        if _should_ignore_key(ref.key, ignored_key_set, include_system_vars):
            continue
        referenced_keys.add(ref.key)
        if ref.key in template_keys:
            continue

        if ref.source_kind in {"workflow", "compose"}:
            code = "EDL006"
            source_label = "workflow" if ref.source_kind == "workflow" else "compose config"
            msg = f"Environment key '{ref.key}' referenced in {source_label} is missing from template."
        elif ref.required:
            code = "EDL001"
            msg = f"Required environment key '{ref.key}' is missing from template."
        else:
            code = "EDL002"
            msg = f"Optional environment key '{ref.key}' is missing from template."

        if code not in ignored_rule_set:
            tpl_name = discovered.template.name if discovered.template else ".env.example"
            diagnostics.append(
                Diagnostic(
                    code=code,
                    severity=RULES[code].severity,
                    message=msg,
                    file=_rel_display(ref.file_path, discovered.root),
                    line=ref.line,
                    key=ref.key,
                    suggestion=f"Add {ref.key}= to {tpl_name}",
                )
            )
            missing_keys_ordered.setdefault(ref.key, ref)

    if discovered.template is not None and "EDL003" not in ignored_rule_set:
        tpl_rel = _rel_display(discovered.template, discovered.root)
        parsed_tpl = parse_template_file(discovered.template)
        for key, entry in sorted(parsed_tpl.entries.items(), key=lambda kv: kv[1].line):
            if _should_ignore_key(key, ignored_key_set, include_system_vars):
                continue
            if key not in referenced_keys:
                diagnostics.append(
                    Diagnostic(
                        code="EDL003",
                        severity=RULES["EDL003"].severity,
                        message=f"Template key '{key}' is not referenced in scanned code or workflows.",
                        file=tpl_rel,
                        line=entry.line,
                        key=key,
                        suggestion=f"Remove '{key}' if obsolete or document why it is required.",
                    )
                )

    diagnostics.sort(key=lambda d: (d.file, d.line, d.code, d.key))
    return ScanReport(
        root=discovered.root,
        template=discovered.template,
        files_scanned=files_scanned,
        syntax_errors=syntax_errors,
        diagnostics=diagnostics,
        missing_template_keys=sorted(missing_keys_ordered.keys()),
    )


def apply_missing_keys_fix(report: ScanReport) -> tuple[Path, list[str]]:
    """Safely append missing keys with empty placeholder values to the template file."""
    target = report.template or (report.root / ".env.example")
    if not report.missing_template_keys:
        return target, []

    existing_keys: set[str] = set()
    existing_text = ""
    if target.exists():
        existing_text = target.read_text(encoding="utf-8", errors="replace")
        existing_keys = set(parse_template_file(target).entries.keys())

    to_add = [k for k in report.missing_template_keys if k not in existing_keys]
    if not to_add:
        return target, []

    lines = [f"{key}=" for key in to_add]
    addition = "\n".join(lines) + "\n"
    if existing_text:
        sep = "" if existing_text.endswith("\n") else "\n"
        new_text = f"{existing_text}{sep}# Added by env-drift-lint\n{addition}"
    else:
        new_text = f"# Generated by env-drift-lint\n{addition}"

    target.write_text(new_text, encoding="utf-8")
    return target, to_add
