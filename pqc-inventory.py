#!/usr/bin/env python3
"""Isolated-mode (-I) safe CLI launcher for pqc-inventory."""
from __future__ import annotations

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))

from pqc_inventory.cli import main

if __name__ == "__main__":
    sys.exit(main())
