"""CLI: python -m csec [paths...] [--sarif out.sarif] [--include DIR] [--no-strict].

Paths can be files or directories (every *.c inside is scanned). Exit status: 0 clean,
1 findings, 2 a file could not be parsed (with --strict, the default).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .analyzer import ParseError, analyze
from .sarif import to_sarif


def _files(paths: list[Path]) -> list[Path]:
    out: list[Path] = []
    for p in paths:
        out.extend(sorted(p.rglob("*.c")) if p.is_dir() else [p])
    return out


def main(argv: list[str] | None = None) -> int:
    """Scan C files and print findings."""
    ap = argparse.ArgumentParser(prog="csec")
    ap.add_argument("paths", nargs="+", type=Path)
    ap.add_argument("--sarif", type=Path, help="also write SARIF 2.1.0 to this file")
    ap.add_argument("-I", "--include", action="append", default=[], help="extra include directory")
    ap.add_argument("-D", "--define", action="append", default=[], help="extra macro definition")
    ap.add_argument("--no-strict", action="store_true", help="warn on parse errors instead of failing")
    a = ap.parse_args(argv)

    extra = [f"-I{d}" for d in a.include] + [f"-D{d}" for d in a.define]
    findings, parse_failed = [], False
    for f in _files(a.paths):
        try:
            findings += analyze(f, extra, strict=not a.no_strict)
        except ParseError as exc:
            print(f"error: {exc}", file=sys.stderr)
            parse_failed = True
    for x in findings:
        print(f"{x.path}:{x.line}:{x.column}: {x.severity}: [{x.rule} {x.cwe}] {x.message}")
    print(f"\n{len(findings)} finding(s) in {len(_files(a.paths))} file(s)", file=sys.stderr)
    if a.sarif:
        a.sarif.write_text(json.dumps(to_sarif(findings, Path.cwd()), indent=1))
    if parse_failed:
        return 2
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
