#!/usr/bin/env python3
"""
scan_concat.py - locate the unsafe string-assembly patterns behind the
gateway stack-overflow incident, across an arbitrary number of modules.

Rule families:
  R1  snprintf/vsnprintf return added to an offset (would-have-written length)
        off += snprintf(buf + off, sizeof(buf) - off, ...)
  R2  "remaining length" computed as (total - offset): unsigned underflow
        remain = sizeof(buf) - off;   ... snprintf(..., size - off, ...)
  R3  strncat given a total-buffer size (or sizeof) instead of free space
        strncat(dst, src, sizeof(dst));
  R4  strlcpy/strlcat return (source length) consumed as bytes copied
        n = strlcpy(d, s, cap);
  R0  unbounded strcpy/strcat/sprintf/vsprintf/gets (no length argument)

The scanner first strips comments and joins continuation lines into logical
statements (semicolon-terminated), so multi-line call layouts are matched as
reliably as single-line ones. It is heuristic, not a full C parser: use it to
drive a migration queue and as a CI gate, not as a proof of absence.

Usage:
    python3 -I scan_concat.py <source-dir-or-file> [...]
    python3 -I scan_concat.py --exclude /3rdparty,/build src/
Exit status: 0 if no findings, 1 otherwise.
"""
from __future__ import annotations

import argparse
import os
import re
import sys
from dataclasses import dataclass

C_EXTS = (".c", ".h", ".cc", ".cpp", ".cxx")

# rule id, severity, compiled regex, explanation, replacement hint
RULES = [
    ("R0a", "critical",
     re.compile(r"\b(?:strcpy|strcat)\s*\("),
     "unbounded strcpy/strcat with no length argument",
     "use msgw_puts()/msgw_putc()"),
    ("R0b", "critical",
     re.compile(r"\b(?:sprintf|vsprintf)\s*\("),
     "unbounded sprintf/vsprintf",
     "use msgw_printf()/msgw_vprintf()"),
    ("R0c", "critical",
     re.compile(r"\bgets\s*\("),
     "gets() cannot be used safely",
     "remove; read bounded input and append via the writer"),
    ("R1", "high",
     re.compile(r"\+=\s*(?:\(\s*\w+\s*\)\s*)?(?:v?snprintf)\s*\("),
     "offset accumulated with snprintf return (would-have-written length)",
     "route through msg_writer_t/mprintf(); check rc<0, discard frame"),
    ("R1b", "high",
     re.compile(r"(?:v?snprintf)\s*\(\s*\w+\s*\+\s*\w+\s*,"),
     "snprintf writes at buf+off with a hand-computed remaining length",
     "use msgw_printf(); never pass sizeof(buf)-off yourself"),
    ("R2", "high",
     re.compile(r"\b\w*(?:remain|remaining|room|left|space)\w*\s*="
                r"[^;]*\b(?:sizeof\s*\([^)]*\)|\b\w+\s*(?:size|cap|len|sz)\w*)"
                r"\s*-\s*\w+"),
     "remaining length = (total - offset): unsigned underflow risk",
     "let the writer own remaining-space tracking (msgw_remain())"),
    ("R2b", "high",
     re.compile(r"(?:v?snprintf|strn?cat)\s*\([^;]*?\b\w+\s*-\s*\w+\s*\)"),
     "size argument 'size-off' can underflow once offset passes the end",
     "use the bounded writer; truncation returns MSGW_ETRUNC"),
    ("R3", "high",
     re.compile(r"\bstrncat\s*\([^;]*?,\s*(?:sizeof\s*\(|\s*\d+\s*(?:\)|,|;))"),
     "strncat length is total buffer size, not space remaining",
     "use msgw_puts()/mstrncat(); bounds against actual free space"),
    ("R4", "high",
     re.compile(r"=\s*(?:\(\s*\w+\s*\)\s*)?strlc(?:py|cat)\s*\("),
     "strlcpy/strlcat return source length, not bytes copied",
     "use mstrlcpy(); cursor advances by bytes actually copied"),
]

SAFE_LIB_HINTS = ("msgbuf.c", "msgbuf.h", "msgbuf_legacy.h",
                  "scan_concat.py", "safe_builder", "fixture")


@dataclass
class Finding:
    path: str
    lineno: int
    rule: str
    severity: str
    text: str
    why: str
    fix: str


def strip_comments(source: str) -> str:
    """Replace // and /* */ comments with spaces (keeping newlines)."""
    out = []
    i = 0
    n = len(source)
    while i < n:
        if source.startswith("/*", i):
            j = source.find("*/", i + 2)
            if j == -1:
                break
            # preserve newlines so line accounting stays correct
            out.append(re.sub(r"[^\n]", " ", source[i:j + 2]))
            i = j + 2
        elif source.startswith("//", i):
            j = source.find("\n", i)
            if j == -1:
                break
            out.append(" " * (j - i))
            i = j
        else:
            out.append(source[i])
            i += 1
    return "".join(out)


def logical_statements(source: str):
    """
    Yield (starting_line, statement_text). Continuation lines are joined into
    one logical statement; a statement ends at a top-level semicolon or at a
    closing brace. Paren/brace depth is tracked so a ';' inside a call's
    argument list cannot split it early.
    """
    lines = source.splitlines()
    buf = ""
    start = 1
    paren = 0
    for idx, line in enumerate(lines, 1):
        if not buf:
            start = idx
        buf += " " + line.strip()
        # Only parenthesis depth matters for call-argument continuation.
        # Braces are treated as ordinary statement boundaries below so a
        # function body cannot swallow every statement into one buffer.
        paren += line.count("(")
        paren -= line.count(")")
        if paren < 0:
            paren = 0
        stripped = buf.rstrip()
        if paren == 0 and (stripped.endswith(";") or stripped.endswith("}")):
            yield start, re.sub(r"\s+", " ", buf).strip()
            buf = ""
    if buf.strip():
        yield start, re.sub(r"\s+", " ", buf).strip()


def scan_source(path: str, source: str):
    findings = []
    cleaned = strip_comments(source)
    for lineno, stmt in logical_statements(cleaned):
        if not stmt:
            continue
        for rule, sev, rx, why, fix in RULES:
            if rx.search(stmt):
                findings.append(Finding(path, lineno, rule, sev,
                                        stmt[:160], why, fix))
    return findings


def iter_files(paths, excluded):
    for p in paths:
        if os.path.isfile(p):
            # Explicitly named files are always yielded; fixture filtering and
            # safe-library filtering happen in main() for walked directories.
            if not any(part in p for part in excluded):
                yield p
            continue
        for base, _dirs, files in os.walk(p):
            for name in sorted(files):
                full = os.path.join(base, name)
                if any(part in full for part in excluded):
                    continue
                if not name.lower().endswith(C_EXTS):
                    continue
                if any(hint in name for hint in SAFE_LIB_HINTS):
                    continue
                yield full


def main(argv=None):
    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="+", help="source directories or files")
    ap.add_argument("--exclude", default="",
                    help="comma-separated path substrings to skip")
    ap.add_argument("--include-fixtures", action="store_true",
                    help="also scan files/dirs named fixture* (off by default)")
    args = ap.parse_args(argv)
    excluded = [p for p in args.exclude.split(",") if p]

    all_findings = []
    explicit = set(args.paths)
    for path in iter_files(args.paths, excluded):
        # Skip fixtures only when discovered via directory walking; an
        # explicitly named fixture file is scanned on purpose.
        if (not args.include_fixtures
                and "fixture" in path.lower()
                and path not in explicit):
            continue
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                source = fh.read()
        except OSError as exc:
            print(f"warning: cannot read {path}: {exc}", file=sys.stderr)
            continue
        all_findings.extend(scan_source(path, source))

    order = {"critical": 0, "high": 1}
    all_findings.sort(key=lambda f: (order.get(f.severity, 9),
                                     f.path, f.lineno))
    for f in all_findings:
        print(f"{f.path}:{f.lineno}: [{f.severity}] {f.rule}")
        print(f"    code: {f.text}")
        print(f"    why : {f.why}")
        print(f"    fix : {f.fix}")

    counts = {}
    for f in all_findings:
        counts[f.rule] = counts.get(f.rule, 0) + 1
    print("\nsummary: " +
          (", ".join(f"{k}={v}" for k, v in sorted(counts.items()))
           if counts else "no unsafe patterns found"))
    return 1 if all_findings else 0


if __name__ == "__main__":
    sys.exit(main())
