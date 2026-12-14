# env-drift-lint

Zero-dependency static AST, JS/TS, Docker Compose, and GitHub Actions scanner that detects environment variable drift against `.env.example` (or `.env.template` / `.env.sample`) before deploy.

## Why env-drift-lint?

Runtime env validators crash only after deployment or inside a container. `env-drift-lint` statically verifies your codebase, workflows, and template files offline in milliseconds:

- **Python AST**: Detects `os.environ["KEY"]`, `os.environ.get("KEY", default)`, `os.getenv("KEY")`, `from os import getenv, environ`, and `"KEY" in os.environ`.
- **JavaScript / TypeScript**: Strips `//` and `/* ... */` comments so commented examples don't trigger false positives, and checks `process.env.*` and `import.meta.env.*` including `??` / `||` fallbacks.
- **GitHub Actions & Docker Compose**: Extracts `${{ secrets.KEY }}`, `${{ vars.KEY }}`, and `${VAR}` / `${VAR:?err}` references.
- **Secret Safety**: Never reads `.env` / `.env.local` / `.env.production` secret files, never echoes credential values, and flags real-looking tokens accidentally committed into `.env.example`.

## Rules

| Code | Severity | Meaning |
| --- | --- | --- |
| `EDL001` | error | Required env key referenced in code is missing from template |
| `EDL002` | warning | Optional env key (with fallback default) is missing from template |
| `EDL003` | warning | Template key is unused across scanned code and workflows |
| `EDL004` | error | Template value looks like a literal credential instead of a placeholder |
| `EDL005` | error | Duplicate env key declared in template |
| `EDL006` | warning | Workflow or Docker Compose env key is missing from template |

## Usage

```bash
pip install env-drift-lint
env-drift-lint .
env-drift-lint --strict --format github
env-drift-lint --format sarif > env-drift.sarif
env-drift-lint --fix
```

## pre-commit

```yaml
repos:
  - repo: https://github.com/rasmis1235/env-drift-lint
    rev: v0.1.0
    hooks:
      - id: env-drift-lint
```
