"""SARIF 2.1.0 output, the format GitHub code scanning and most CI security tools read."""

from __future__ import annotations

from pathlib import Path

from . import __version__
from .analyzer import RULES, Finding


def to_sarif(findings: list[Finding], root: Path | None = None) -> dict:
    """Build a SARIF log with one run, every rule described, and one result per finding."""
    rules = [
        {
            "id": rid,
            "name": desc,
            "shortDescription": {"text": desc},
            "defaultConfiguration": {"level": level},
            "properties": {"tags": ["security", cwe], "cwe": cwe},
            "helpUri": f"https://cwe.mitre.org/data/definitions/{cwe.split('-')[1]}.html",
        }
        for rid, (level, cwe, desc) in RULES.items()
    ]

    def uri(path: str) -> str:
        p = Path(path)
        if root is not None:
            try:
                return p.resolve().relative_to(root.resolve()).as_posix()
            except ValueError:
                pass
        return p.as_posix()

    results = [
        {
            "ruleId": f.rule,
            "level": f.severity,
            "message": {"text": f.message},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": uri(f.path)},
                        "region": {"startLine": f.line, "startColumn": f.column},
                    }
                }
            ],
        }
        for f in findings
    ]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {"tool": {"driver": {"name": "csec-lint", "version": __version__, "rules": rules}}, "results": results}
        ],
    }
