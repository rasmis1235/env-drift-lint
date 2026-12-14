"""CLI integration and security boundary tests for env-drift-lint."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SRC_DIR))

from env_drift_lint.discover import discover_project_files, validate_safe_path
from env_drift_lint.scanner import scan_project


class TestCliAndSecurity(unittest.TestCase):
    def test_refuses_template_traversal_and_null_byte(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaises(ValueError):
                validate_safe_path("../outside.env", base_dir=root)
            with self.assertRaises(ValueError):
                validate_safe_path("bad\x00.env", base_dir=root)

    def test_ignores_real_dotenv_files_and_does_not_leak_secrets(self) -> None:
        fake_gh_token = "ghp_" + "A" * 36
        real_env_secret = "REAL_PRIVATE_SECRET_VALUE_98765"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env").write_text(f"API_KEY={real_env_secret}\n", encoding="utf-8")
            (root / ".env.production").write_text(f"OTHER={real_env_secret}\n", encoding="utf-8")
            (root / ".env.example").write_text(f"API_KEY={fake_gh_token}\nSAFE_KEY=your_value_here\n", encoding="utf-8")
            (root / "app.py").write_text("import os\nos.environ['API_KEY']\nos.environ['SAFE_KEY']\n", encoding="utf-8")

            report = scan_project(root)
            edl004 = [d for d in report.diagnostics if d.code == "EDL004"]
            self.assertEqual(len(edl004), 1)
            self.assertNotIn(fake_gh_token, edl004[0].message)
            self.assertNotIn(fake_gh_token, edl004[0].suggestion)
            self.assertNotIn(real_env_secret, str(report))

            discovered = discover_project_files(root)
            self.assertEqual(discovered.template.name, ".env.example")

    def test_cli_outputs_json_sarif_and_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env.example").write_text("KNOWN_VAR=placeholder\n", encoding="utf-8")
            (root / "mod.py").write_text("import os\nos.environ['KNOWN_VAR']\n", encoding="utf-8")

            env = {**os.environ, "PYTHONPATH": str(SRC_DIR)}
            res_ok = subprocess.run(
                [sys.executable, "-m", "env_drift_lint", str(root), "--strict", "--format", "json"],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(res_ok.returncode, 0, msg=res_ok.stderr)
            payload = json.loads(res_ok.stdout)
            self.assertEqual(payload["errors"], 0)
            self.assertEqual(payload["warnings"], 0)

            (root / "mod.py").write_text("import os\nos.environ['MISSING_REQ']\n", encoding="utf-8")
            res_fail = subprocess.run(
                [sys.executable, "-m", "env_drift_lint", str(root), "--format", "sarif"],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(res_fail.returncode, 1)
            sarif = json.loads(res_fail.stdout)
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertGreaterEqual(len(sarif["runs"][0]["results"]), 1)


if __name__ == "__main__":
    unittest.main()
