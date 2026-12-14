"""Output formatters (text, json, sarif, github) for env-drift-lint."""

from __future__ import annotations

import json

from env_drift_lint import __version__
from env_drift_lint.catalog import RULES
from env_drift_lint.scanner import ScanReport


def format_text(report: ScanReport, *, strict: bool = False) -> str:
    """Format scan findings as human-readable terminal text."""
    lines: list[str] = []
    for diag in report.diagnostics:
        sev = "error" if (strict and diag.severity == "warning") else diag.severity
        lines.append(f"{diag.file}:{diag.line}: {sev}[{diag.code}] {diag.message}")
        if diag.suggestion:
            lines.append(f"  help: {diag.suggestion}")

    errors, warnings = report.count_by_severity(strict=strict)
    tpl_label = report.template.name if report.template is not None else "none"
    summary = (
        f"Checked {report.files_scanned} file(s) (template: {tpl_label}): "
        f"{errors} error(s), {warnings} warning(s)."
    )
    if lines:
        lines.append("")
    lines.append(summary)
    return "\n".join(lines)


def format_json(report: ScanReport, *, strict: bool = False) -> str:
    """Format scan findings as machine-readable JSON."""
    errors, warnings = report.count_by_severity(strict=strict)
    payload = {
        "version": __version__,
        "template": report.template.name if report.template is not None else None,
        "files_scanned": report.files_scanned,
        "syntax_errors": report.syntax_errors,
        "errors": errors,
        "warnings": warnings,
        "missing_template_keys": report.missing_template_keys,
        "diagnostics": [
            {
                "code": d.code,
                "severity": "error" if (strict and d.severity == "warning") else d.severity,
                "message": d.message,
                "file": d.file,
                "line": d.line,
                "key": d.key,
                "suggestion": d.suggestion,
            }
            for d in report.diagnostics
        ],
    }
    return json.dumps(payload, indent=2)


def format_sarif(report: ScanReport, *, strict: bool = False) -> str:
    """Format scan findings as SARIF 2.1.0 for GitHub Code Scanning."""
    rules_payload = [
        {
            "id": rule.code,
            "name": rule.code,
            "shortDescription": {"text": rule.summary},
        }
        for rule in RULES.values()
    ]
    results_payload = [
        {
            "ruleId": d.code,
            "level": "error" if (strict or d.severity == "error") else "warning",
            "message": {"text": d.message},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": d.file},
                        "region": {"startLine": max(1, d.line)},
                    }
                }
            ],
        }
        for d in report.diagnostics
    ]
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "env-drift-lint",
                        "version": __version__,
                        "rules": rules_payload,
                    }
                },
                "results": results_payload,
            }
        ],
    }
    return json.dumps(sarif, indent=2)


def format_github(report: ScanReport, *, strict: bool = False) -> str:
    """Format scan findings as GitHub Actions workflow commands."""
    lines: list[str] = []
    for d in report.diagnostics:
        level = "error" if (strict or d.severity == "error") else "warning"
        msg = f"[{d.code}] {d.message}"
        if d.suggestion:
            msg = f"{msg} ({d.suggestion})"
        lines.append(f"::{level} file={d.file},line={max(1, d.line)}::{msg}")
    return "\n".join(lines)
