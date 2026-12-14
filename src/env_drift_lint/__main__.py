"""Module entrypoint for python -m env_drift_lint."""

from __future__ import annotations

import sys

from env_drift_lint.cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
