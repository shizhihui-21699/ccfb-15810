#!/usr/bin/env python3
"""
test_scanner.py - regression checks for scan_concat.py.

Asserts that every rule family fires on the synthetic unsafe fixture and that
the hardened library + safe builder produce zero findings (no false positives
on the replacement API). Run with -I so a planted local module cannot shadow
the stdlib.
"""
from __future__ import annotations

import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SCANNER = os.path.join(ROOT, "tools", "scan_concat.py")
FIXTURE = os.path.join(ROOT, "tests", "fixtures", "fixture_unsafe.c")

# Rule families that must each appear at least once on the fixture.
EXPECTED_FAMILIES = {"R0", "R1", "R2", "R3", "R4"}

# Directories that implement the safe API: must be clean.
CLEAN_TARGETS = [
    os.path.join(ROOT, "src"),
    os.path.join(ROOT, "include"),
    os.path.join(ROOT, "demo", "safe_builder.c"),
]


def run_scanner(targets, extra=None):
    cmd = [sys.executable, "-I", SCANNER] + list(targets) + (extra or [])
    proc = subprocess.run(cmd, capture_output=True, text=True)
    return proc.returncode, proc.stdout + proc.stderr


def family(rule_id: str) -> str:
    return rule_id.rstrip("abc")


def main() -> int:
    failures = 0

    rc, out = run_scanner([FIXTURE])
    found = {line.split("]")[1].strip().split()[0]
             for line in out.splitlines() if "]" in line and ".c:" in line}
    found_families = {family(r) for r in found}
    missing = EXPECTED_FAMILIES - found_families
    if rc != 1:
        print(f"FAIL: fixture scan should exit 1, got {rc}")
        failures += 1
    if missing:
        print(f"FAIL: fixture missed rule families {sorted(missing)}")
        failures += 1
    else:
        print(f"OK: fixture detected all families {sorted(EXPECTED_FAMILIES)}")

    rc, out = run_scanner(CLEAN_TARGETS)
    if rc != 0:
        print("FAIL: safe library produced findings (false positives):")
        print(out)
        failures += 1
    else:
        print("OK: hardened library and safe builder are scanner-clean")

    print(("ALL SCANNER TESTS PASSED" if failures == 0
           else f"{failures} SCANNER TEST(S) FAILED"))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
