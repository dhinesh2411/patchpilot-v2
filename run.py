#!/usr/bin/env python3
"""PatchPilot v2 launcher: `python run.py <validate-config|init-db|serve|run> ...`."""
from app.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
