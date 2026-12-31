#!/usr/bin/env python3
"""Static redline checker enforcing zero forbidden external brands, zero internal doc references, zero credentials, and zero privacy/local-env leaks."""

from __future__ import annotations

import sys

from landrive_pt_sites.cli import main

if __name__ == "__main__":
    raise SystemExit(main(["check-redlines", *sys.argv[1:]]))
