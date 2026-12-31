#!/usr/bin/env python3
"""Convenience wrapper for syncing and validating the PT Sites declarative pack."""

from __future__ import annotations

import sys

from landrive_pt_sites.cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
