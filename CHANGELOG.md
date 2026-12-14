# Changelog

## 0.1.0 - 2026-12-14

- Initial release of `env-drift-lint`.
- Added Python AST scanner (`os.environ[...]`, `os.environ.get(...)`, `os.getenv(...)`).
- Added JS/TS comment-aware scanner (`process.env.*`, `import.meta.env.*`).
- Added GitHub Actions (`${{ secrets.* }}`, `${{ vars.* }}`) and Docker Compose (`${VAR}`) scanners.
- Added `.env.example`/`.env.template`/`.env.sample` parser with duplicate key (`EDL005`) and real-secret leakage (`EDL004`) detection.
- Added `text`, `json`, `sarif`, and `github` output formats plus `--fix` to append missing keys safely.
