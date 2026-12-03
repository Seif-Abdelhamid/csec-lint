import json
import re
from pathlib import Path

import pytest

from csec.__main__ import main
from csec.analyzer import RULES, ParseError, analyze, canonical
from csec.sarif import to_sarif

FIX = Path(__file__).parent / "fixtures"


def expected(path: Path) -> set[tuple[int, str]]:
    return {
        (i, m) for i, line in enumerate(path.read_text().splitlines(), 1) for m in re.findall(r"expect: (C\d{3})", line)
    }


@pytest.mark.parametrize("path", sorted(FIX.glob("*.c")), ids=lambda p: p.name)
def test_fixture_findings_match_annotations_exactly(path):
    got = {(f.line, f.rule) for f in analyze(path)}
    assert got == expected(path), f"missed {expected(path) - got}, extra {got - expected(path)}"


def test_every_rule_has_a_positive_fixture():
    hit = {rule for p in FIX.glob("*.c") for _, rule in expected(p)}
    assert hit == set(RULES)


def test_fortified_names_are_normalized():
    assert canonical("__builtin___strcpy_chk") == "strcpy"
    assert canonical("__builtin___memcpy_chk") == "memcpy"
    assert canonical("__memcpy_chk") == "memcpy"
    assert canonical("printf") == "printf"


def test_unparseable_file_fails_loudly(tmp_path):
    bad = tmp_path / "bad.c"
    bad.write_text('#include "does_not_exist.h"\nint f(void) { return missing(); }\n')
    with pytest.raises(ParseError):
        analyze(bad)
    assert analyze(bad, strict=False) == []  # non-strict mode still runs, with a warning


def test_cli_exit_codes_and_sarif(tmp_path, capsys):
    out = tmp_path / "r.sarif"
    assert main([str(FIX / "c001_unbounded.c"), "--sarif", str(out)]) == 1
    sarif = json.loads(out.read_text())
    assert sarif["version"] == "2.1.0"
    assert {r["ruleId"] for r in sarif["runs"][0]["results"]} == {"C001"}
    assert len(sarif["runs"][0]["tool"]["driver"]["rules"]) == len(RULES)
    clean = tmp_path / "clean.c"
    clean.write_text('#include <stdio.h>\nint main(void) { puts("hi"); return 0; }\n')
    assert main([str(clean)]) == 0


def test_sarif_uris_are_relative_to_root(tmp_path):
    f = analyze(FIX / "c006_shell.c")
    doc = to_sarif(f, FIX.parent)
    uri = doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri == "fixtures/c006_shell.c"
