"""Unit tests for env-drift-lint parsers, scanner, and --fix."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from env_drift_lint.scanner import apply_missing_keys_fix, scan_project


class TestEnvDriftScanner(unittest.TestCase):
    def test_detects_missing_required_optional_and_unused_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env.example").write_text(
                "DATABASE_URL=postgres://user:pass@localhost/app\nSTALE_VAR=unused\n",
                encoding="utf-8",
            )
            (root / "app.py").write_text(
                "\n".join(
                    [
                        "import os",
                        "from os import getenv",
                        'db = os.environ["DATABASE_URL"]',
                        'api_key = os.environ["API_KEY"]',
                        'mode = getenv("APP_MODE", "prod")',
                        'explicit_req = os.getenv("SECRET_SALT", None)',
                        'path_ok = os.getenv("PATH")',
                    ]
                ),
                encoding="utf-8",
            )
            report = scan_project(root)
            by_key = {(d.code, d.key): d for d in report.diagnostics}

            self.assertIn(("EDL001", "API_KEY"), by_key)
            self.assertIn(("EDL001", "SECRET_SALT"), by_key)
            self.assertIn(("EDL002", "APP_MODE"), by_key)
            self.assertIn(("EDL003", "STALE_VAR"), by_key)
            self.assertNotIn(("EDL001", "DATABASE_URL"), by_key)
            self.assertNotIn(("EDL002", "PATH"), by_key)

    def test_js_ts_strips_comments_and_handles_fallbacks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env.example").write_text("VITE_API_URL=http://localhost\n", encoding="utf-8")
            (root / "config.ts").write_text(
                "\n".join(
                    [
                        "// process.env.COMMENTED_OUT",
                        "/* const x = process.env.BLOCK_COMMENTED */",
                        "export const api = import.meta.env.VITE_API_URL;",
                        "export const stripe = process.env.STRIPE_KEY;",
                        "export const port = process.env.APP_PORT ?? '3000';",
                    ]
                ),
                encoding="utf-8",
            )
            report = scan_project(root)
            codes_keys = {(d.code, d.key) for d in report.diagnostics}

            self.assertIn(("EDL001", "STRIPE_KEY"), codes_keys)
            self.assertIn(("EDL002", "APP_PORT"), codes_keys)
            self.assertNotIn(("EDL001", "COMMENTED_OUT"), codes_keys)
            self.assertNotIn(("EDL001", "BLOCK_COMMENTED"), codes_keys)
            self.assertNotIn(("EDL003", "VITE_API_URL"), codes_keys)

    def test_workflows_and_docker_compose(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env.example").write_text("DEPLOY_HOST=example.com\n", encoding="utf-8")
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "deploy.yml").write_text(
                "\n".join(
                    [
                        "steps:",
                        "  - env:",
                        "      TOKEN: ${{ secrets.GITHUB_TOKEN }}",
                        "      API_TOKEN: ${{ secrets.DEPLOY_API_TOKEN }}",
                        "      REGION: ${{ vars.DEPLOY_REGION }}",
                    ]
                ),
                encoding="utf-8",
            )
            (root / "docker-compose.yml").write_text(
                "services:\n  web:\n    environment:\n      - REDIS_URL=${REDIS_URL}\n      - PORT=${PORT:-8000}\n",
                encoding="utf-8",
            )
            report = scan_project(root)
            codes_keys = {(d.code, d.key) for d in report.diagnostics}
            self.assertIn(("EDL006", "DEPLOY_API_TOKEN"), codes_keys)
            self.assertIn(("EDL006", "DEPLOY_REGION"), codes_keys)
            self.assertIn(("EDL006", "REDIS_URL"), codes_keys)
            self.assertIn(("EDL006", "PORT"), codes_keys)
            self.assertNotIn(("EDL006", "GITHUB_TOKEN"), codes_keys)

    def test_duplicate_keys_and_fix_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env.example").write_text("FOO=bar\nFOO=baz\n", encoding="utf-8")
            (root / "main.py").write_text("import os\na = os.environ['FOO']\nb = os.environ['MISSING_B']\n", encoding="utf-8")
            report = scan_project(root)
            self.assertTrue(any(d.code == "EDL005" and d.key == "FOO" for d in report.diagnostics))
            self.assertEqual(report.missing_template_keys, ["MISSING_B"])

            target, added = apply_missing_keys_fix(report)
            self.assertEqual(added, ["MISSING_B"])
            self.assertIn("MISSING_B=", target.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
