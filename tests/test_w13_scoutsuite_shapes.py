"""ScoutSuite results of the wrong shape must not crash ``cloudg ingest`` (W13).

The W9 fuzzer found that valid JSON such as ``{"services": "x"}`` stopped
the ScoutSuite parser with an AttributeError; W11 left that gap open in
the fuzz harness (``KNOWN_SCOUTSUITE_GAP_ERRORS``). These tests pin each
malformed field in the default mode (the part is skipped with a warning)
and in strict mode (``ReportParseError`` naming the field), and prove
compatibility: a frozen copy of the old parser and the new one are run
side by side on every ScoutSuite fixture in the suite and on thousands of
random and mutated reports. Wherever the old parser did not raise, the new
one gives the same findings in the same order, records no failure and does
not raise in strict mode either.
"""

from __future__ import annotations

import json
import logging
import random
import sys
from pathlib import Path
from typing import Any

import pytest

from cloudg.exceptions import ReportParseError, ScannerOutputError
from cloudg.ingest import parse_report
from cloudg.scanners.scoutsuite import ScoutSuiteScanner
from cloudg.schema.models import Finding, Severity

ROOT = Path(__file__).resolve().parent.parent
CORPUS = ROOT / "fuzz" / "corpus" / "scanner_reports"

GOOD_FINDING = {
    "description": "Bucket without encryption",
    "rationale": "Data at rest should be encrypted",
    "remediation": "Enable encryption",
    "level": "danger",
    "flagged_items": 1,
    "items": ["arn:aws:s3:::my-bucket"],
    "references": [],
}


def _report(findings: Any, service: str = "s3") -> dict[str, Any]:
    return {"services": {service: {"findings": findings}}}


def _one(finding: dict[str, Any], key: str = "rule") -> dict[str, Any]:
    return _report({key: finding})


def _write(tmp_path: Path, data: Any, name: str = "scoutsuite_results_aws.js") -> str:
    path = tmp_path / name
    body = data if isinstance(data, str) else json.dumps(data)
    path.write_text("scoutsuite_results =\n" + body + ";")
    return str(path)


def _dump(findings: list[Finding]) -> list[dict[str, Any]]:
    """Findings without the fields that differ on every run (id, time)."""
    return [f.model_dump(exclude={"id", "detected_at"}) for f in findings]


# ─────────────────────────────────────────────────────────────────────
# Frozen copy of the parser before W13, the reference for compatibility
# ─────────────────────────────────────────────────────────────────────

_LEGACY_SEVERITY = {
    "danger": Severity.CRITICAL,
    "warning": Severity.HIGH,
    "caution": Severity.MEDIUM,
    "good": Severity.INFO,
}


def _legacy_frameworks(finding_data: dict[str, Any]) -> list[str]:
    frameworks: list[str] = []
    for entry in finding_data.get("compliance") or []:
        name = str(entry.get("name", "") if isinstance(entry, dict) else entry).lower()
        if "cis" in name and "CIS" not in frameworks:
            frameworks.append("CIS")
    return frameworks


def _legacy_extract(data: dict[str, Any]) -> list[Finding]:
    """``ScoutSuiteScanner._extract_findings`` as it was at 73347c2."""
    findings: list[Finding] = []
    services = data.get("services", {})
    for service_name, service_data in services.items():
        if not isinstance(service_data, dict):
            continue
        findings_data = service_data.get("findings", {})
        for finding_key, finding_data in findings_data.items():
            if not isinstance(finding_data, dict):
                continue
            flagged_items = finding_data.get("flagged_items", 0)
            if flagged_items == 0:
                continue
            severity_str = finding_data.get("level", "warning").lower()
            severity = _LEGACY_SEVERITY.get(severity_str, Severity.MEDIUM)
            frameworks = _legacy_frameworks(finding_data)
            items = finding_data.get("items", [])
            for item in items:
                findings.append(
                    Finding(
                        resource_id=item if isinstance(item, str) else str(item),
                        resource_arn=item if isinstance(item, str) else "",
                        severity=severity,
                        title=f"[ScoutSuite] {service_name}: {finding_data.get('description', finding_key)}",
                        description=finding_data.get("rationale", ""),
                        remediation=finding_data.get("remediation", ""),
                        source_tool="scoutsuite",
                        source_finding_id=finding_key,
                        compliance_frameworks=list(frameworks),
                    )
                )
    return findings


def _legacy(data: dict[str, Any]) -> list[Finding] | None:
    """The old parser's findings, or None where it raised."""
    try:
        return _legacy_extract(data)
    except Exception:  # noqa: BLE001 - any error is the crash being fixed
        return None


def _check_compatible(data: dict[str, Any]) -> bool:
    """Run old and new parsers on ``data``; True when the old one raised.

    Where the old parser gave findings, the new one gives the same in
    both modes and records no failure. Where it raised, the new default
    mode does not, and strict mode raises ReportParseError at most.
    """
    old = _legacy(data)
    reader = ScoutSuiteScanner._report_reader(False)
    new = reader._extract_findings(data, source="report.js")
    if old is not None:
        assert _dump(new) == _dump(old), data
        assert reader.failures == [], data
        strict = ScoutSuiteScanner._report_reader(True)._extract_findings(data, source="r.js")
        assert _dump(strict) == _dump(old), data
        return False
    assert reader.failures, data
    with pytest.raises(ReportParseError):
        ScoutSuiteScanner._report_reader(True)._extract_findings(data, source="r.js")
    return True


# ─────────────────────────────────────────────────────────────────────
# Each malformed field: skipped by default, named in strict mode
# ─────────────────────────────────────────────────────────────────────

MALFORMED = [
    ({"services": "x"}, "'services' of the results is not an object"),
    ({"services": []}, "'services' of the results is not an object"),
    ({"services": None}, "'services' of the results is not an object"),
    ({"services": 1}, "'services' of the results is not an object"),
    (_report("x"), "'findings' of a service is not an object"),
    (_report([]), "'findings' of a service is not an object"),
    (_report(None), "'findings' of a service is not an object"),
    (_one({**GOOD_FINDING, "level": 3}), "'level' of a finding is not a string"),
    (_one({**GOOD_FINDING, "level": None}), "'level' of a finding is not a string"),
    (_one({**GOOD_FINDING, "level": 3, "items": []}), "'level' of a finding is not a string"),
    (_one({**GOOD_FINDING, "compliance": 1}), "'compliance' of a finding is not a list"),
    (_one({**GOOD_FINDING, "compliance": True}), "'compliance' of a finding is not a list"),
    (_one({**GOOD_FINDING, "items": 1}), "'items' of a finding is not a list"),
    (_one({**GOOD_FINDING, "items": None}), "'items' of a finding is not a list"),
    (_one({**GOOD_FINDING, "items": True}), "'items' of a finding is not a list"),
    (_one({**GOOD_FINDING, "rationale": 1}), "'rationale' of a finding is not a string"),
    (_one({**GOOD_FINDING, "rationale": None}), "'rationale' of a finding is not a string"),
    (_one({**GOOD_FINDING, "remediation": []}), "'remediation' of a finding is not a string"),
    (_one({**GOOD_FINDING, "remediation": 2}), "'remediation' of a finding is not a string"),
]


@pytest.mark.parametrize(("data", "message"), MALFORMED)
def test_legacy_parser_crashed_on_these(data, message):
    assert _legacy(data) is None


@pytest.mark.parametrize(("data", "message"), MALFORMED)
def test_malformed_part_is_skipped_with_a_warning(tmp_path, caplog, data, message):
    with caplog.at_level(logging.WARNING, logger="cloudg.scanners.scoutsuite"):
        findings = parse_report("scoutsuite", _write(tmp_path, data))
    assert findings == []
    assert message in caplog.text


@pytest.mark.parametrize(("data", "message"), MALFORMED)
def test_malformed_part_raises_in_strict_mode(tmp_path, data, message):
    path = _write(tmp_path, data)
    with pytest.raises(ReportParseError) as excinfo:
        ScoutSuiteScanner.parse_report(path, strict=True)
    assert excinfo.value.detail == f"malformed report: {message}"
    assert excinfo.value.path == path
    assert message in str(excinfo.value)


def test_only_the_malformed_finding_is_skipped(tmp_path):
    data = _report(
        {
            "a-good": GOOD_FINDING,
            "b-bad": {**GOOD_FINDING, "items": 7},
            "c-good": {**GOOD_FINDING, "items": ["arn:aws:s3:::other"]},
        }
    )
    findings = ScoutSuiteScanner.parse_report(_write(tmp_path, data))
    assert [(f.source_finding_id, f.resource_id) for f in findings] == [
        ("a-good", "arn:aws:s3:::my-bucket"),
        ("c-good", "arn:aws:s3:::other"),
    ]


def test_only_the_malformed_service_is_skipped(tmp_path):
    data = {
        "services": {
            "ec2": {"findings": "x"},
            "s3": {"findings": {"rule": GOOD_FINDING}},
        }
    }
    findings = ScoutSuiteScanner.parse_report(_write(tmp_path, data))
    assert [f.title for f in findings] == ["[ScoutSuite] s3: Bucket without encryption"]


def test_a_malformed_file_does_not_stop_the_next_file(tmp_path):
    _write(tmp_path, {"services": "x"}, name="scoutsuite_results_a.js")
    _write(tmp_path, _one(GOOD_FINDING), name="scoutsuite_results_b.js")
    findings = ScoutSuiteScanner.parse_report(str(tmp_path))
    assert [f.source_finding_id for f in findings] == ["rule"]


def test_default_mode_records_each_problem_in_failures():
    reader = ScoutSuiteScanner._report_reader(False)
    data = _report({"a": {**GOOD_FINDING, "level": 1}, "b": {**GOOD_FINDING, "items": 1}})
    assert reader._extract_findings(data, source="r.js") == []
    assert [f.detail for f in reader.failures] == [
        "malformed report: 'level' of a finding is not a string",
        "malformed report: 'items' of a finding is not a list",
    ]
    assert all(isinstance(f, ReportParseError) for f in reader.failures)
    assert reader.errors == []  # a malformed part does not stop the run


def test_results_that_are_not_an_object_called_directly():
    reader = ScoutSuiteScanner._report_reader(False)
    assert reader._extract_findings([1]) == []  # type: ignore[arg-type]
    assert reader.failures[0].detail == "malformed report: the results are not an object"


def test_extract_findings_still_takes_data_alone():
    scanner = ScoutSuiteScanner(report_dir="/nonexistent")
    assert [f.source_finding_id for f in scanner._extract_findings(_one(GOOD_FINDING))] == ["rule"]


# ─────────────────────────────────────────────────────────────────────
# Shapes the old parser read without raising: same findings, even strict
# ─────────────────────────────────────────────────────────────────────

ALWAYS_PARSED = [
    {},
    {"services": {}},
    {"services": {"s3": "x"}},
    {"services": {"s3": {}}},
    _report({}),
    _report({"rule": "x"}),
    _one({**GOOD_FINDING, "flagged_items": 0, "level": 3, "items": 1, "rationale": 1}),
    _one({**GOOD_FINDING, "flagged_items": False, "compliance": 5}),
    _one({**GOOD_FINDING, "flagged_items": 0.0, "level": None}),
    _one({**GOOD_FINDING, "items": "ab"}),  # walked character by character
    _one({**GOOD_FINDING, "items": {"k1": 1, "k2": 2}}),  # walked key by key
    _one({**GOOD_FINDING, "items": [1, None, {"a": 1}, ["x"]]}),
    _one({**GOOD_FINDING, "items": [], "rationale": 1, "remediation": 2}),
    _one({**GOOD_FINDING, "items": "", "rationale": None}),
    _one({**GOOD_FINDING, "items": {}, "remediation": []}),
    _one({**GOOD_FINDING, "remediation": None}),
    _one({**GOOD_FINDING, "compliance": "CIS"}),
    _one({**GOOD_FINDING, "compliance": {"cis aws": 1}}),
    _one({**GOOD_FINDING, "compliance": [1, None, {"name": 5}, {"name": "CIS"}]}),
    _one({**GOOD_FINDING, "compliance": 0}),
    _one({**GOOD_FINDING, "compliance": None}),
    _one({**GOOD_FINDING, "description": {"a": 1}}),
    _one({**GOOD_FINDING, "level": "UNKNOWN", "flagged_items": "many"}),
    _one({k: v for k, v in GOOD_FINDING.items() if k not in ("level", "rationale")}),
]


@pytest.mark.parametrize("data", ALWAYS_PARSED)
def test_shapes_that_always_parsed_still_parse_identically(tmp_path, data):
    old = _legacy(data)
    assert old is not None
    path = _write(tmp_path, data)
    assert _dump(ScoutSuiteScanner.parse_report(path)) == _dump(old)
    assert _dump(ScoutSuiteScanner.parse_report(path, strict=True)) == _dump(old)


def test_string_items_still_give_one_finding_per_character(tmp_path):
    data = _one({**GOOD_FINDING, "items": "ab"})
    findings = ScoutSuiteScanner.parse_report(_write(tmp_path, data), strict=True)
    assert [f.resource_id for f in findings] == ["a", "b"]


# ─────────────────────────────────────────────────────────────────────
# A scan run, and the command line
# ─────────────────────────────────────────────────────────────────────


def _run_dir(tmp_path: Path, data: Any) -> ScoutSuiteScanner:
    _write(tmp_path, data)
    return ScoutSuiteScanner(report_dir=str(tmp_path))


def test_run_output_records_the_problem(tmp_path, caplog):
    scanner = _run_dir(tmp_path, {"services": "x"})
    with caplog.at_level(logging.WARNING, logger="cloudg.scanners.scoutsuite"):
        assert scanner._parse_output() == []
    assert len(scanner.failures) == 1
    assert isinstance(scanner.failures[0], ScannerOutputError)
    assert not isinstance(scanner.failures[0], ReportParseError)
    assert "'services' of the results is not an object" in caplog.text


def test_run_output_raises_scanner_output_error_when_strict(tmp_path):
    _write(tmp_path, {"services": "x"})
    scanner = ScoutSuiteScanner(report_dir=str(tmp_path), strict=True)
    with pytest.raises(ScannerOutputError, match="'services' of the results"):
        scanner._parse_output()


@pytest.mark.parametrize(
    "data",
    [{"services": "x"}, _report(1), _one({**GOOD_FINDING, "items": 1})],
)
def test_cli_ingest_does_not_crash(tmp_path, data):
    from click.testing import CliRunner

    from cloudg.cli import cli

    report = _write(tmp_path, data)
    res = CliRunner().invoke(
        cli, ["ingest", "--scoutsuite", report, "-o", str(tmp_path / "out"), "--format", "json"]
    )
    assert res.exception is None, res.output
    assert res.exit_code == 0


# ─────────────────────────────────────────────────────────────────────
# Compatibility proof: every fixture, then thousands of generated reports
# ─────────────────────────────────────────────────────────────────────


def _fixture_reports() -> list[dict[str, Any]]:
    """Every ScoutSuite results object the rest of the suite feeds the parser."""
    sys.path.insert(0, str(ROOT))
    try:
        from tests.compat._fixtures import SCOUTSUITE_RESULTS
        from tests.test_ingest import SCOUTSUITE_JS
    finally:
        sys.path.remove(str(ROOT))
    reports = [SCOUTSUITE_RESULTS, json.loads(SCOUTSUITE_JS.split("=", 1)[1].rstrip(";"))]
    for seed in sorted(CORPUS.glob("scoutsuite*")):
        text = seed.read_bytes()[1:].decode()
        reports.append(json.loads(text.split("=", 1)[1].strip().rstrip(";")))
    return reports + [d for d in ALWAYS_PARSED if isinstance(d, dict)]


def test_every_fixture_gives_identical_findings():
    reports = _fixture_reports()
    assert len(reports) >= 4
    for data in reports:
        assert _check_compatible(data) is False


#: Keys and leaves for random shapes, so generated values reach every field
KEYS = [
    "services",
    "findings",
    "flagged_items",
    "level",
    "items",
    "compliance",
    "name",
    "description",
    "rationale",
    "remediation",
    "references",
    "s3",
]
LEAVES: list[Any] = [None, True, False, 0, 1, 2.5, "", "x", "danger", "cis", [], {}]

GOOD_VALUES: dict[str, list[Any]] = {
    "level": ["danger", "warning", "caution", "good", "DANGER", "other"],
    "flagged_items": [0, 1, 2, True, False, 0.0, "3"],
    "items": [[], ["arn:aws:s3:::b"], ["i-1", "i-2"], [1, "x"], "ab", {"k": 1}],
    "compliance": [None, [], [{"name": "CIS AWS"}], ["cis"], [{"name": "PCI"}, "x"]],
    "rationale": ["why", ""],
    "remediation": ["fix", "", None],
    "description": ["Bucket", ""],
    "references": [[], ["https://example.com"]],
}


def _shape(rnd: random.Random, depth: int = 0) -> Any:
    roll = rnd.random()
    if depth > 3 or roll < 0.35:
        return rnd.choice(LEAVES)
    if roll < 0.6:
        return [_shape(rnd, depth + 1) for _ in range(rnd.randint(0, 3))]
    return {rnd.choice(KEYS): _shape(rnd, depth + 1) for _ in range(rnd.randint(0, 4))}


def _maybe(rnd: random.Random, good: Any) -> Any:
    """Usually the well-typed value; sometimes a random shape instead."""
    return _shape(rnd, 2) if rnd.random() < 0.08 else good


def _finding(rnd: random.Random) -> dict[str, Any]:
    finding: dict[str, Any] = {}
    for field, values in GOOD_VALUES.items():
        if rnd.random() < 0.9:
            finding[field] = _maybe(rnd, rnd.choice(values))
    return finding


def _generated_report(rnd: random.Random) -> dict[str, Any]:
    services: dict[str, Any] = {}
    for name in rnd.sample(["s3", "iam", "ec2"], rnd.randint(0, 3)):
        findings = {f"rule-{i}": _maybe(rnd, _finding(rnd)) for i in range(rnd.randint(0, 3))}
        services[name] = _maybe(rnd, {"findings": _maybe(rnd, findings)})
    return {"services": _maybe(rnd, services)}


def _mutate(rnd: random.Random, value: Any) -> Any:
    """``value`` with some of its nested values swapped for random shapes."""
    if rnd.random() < 0.12:
        return _shape(rnd, 2)
    if isinstance(value, dict):
        return {k: _mutate(rnd, v) for k, v in value.items()}
    if isinstance(value, list):
        return [_mutate(rnd, v) for v in value]
    return value


def test_generated_reports_are_compatible():
    rnd = random.Random("w13-generated")
    crashed = sum(_check_compatible(_generated_report(rnd)) for _ in range(3000))
    # Both kinds of input are covered: old crashes and old successes
    assert 100 < crashed < 2900


def test_random_shapes_are_compatible():
    rnd = random.Random("w13-random")
    for _ in range(1500):
        value = _shape(rnd)
        _check_compatible(value if isinstance(value, dict) else {"services": value})


def test_mutated_fixtures_are_compatible():
    rnd = random.Random("w13-mutate")
    reports = _fixture_reports()
    crashed = 0
    for _ in range(2000):
        mutated = _mutate(rnd, rnd.choice(reports))
        if isinstance(mutated, dict):
            crashed += _check_compatible(mutated)
    assert crashed > 50


def test_generated_reports_through_files(tmp_path):
    """A smaller batch through the file reader and ``cloudg.ingest``."""
    rnd = random.Random("w13-files")
    for _ in range(200):
        data = _generated_report(rnd)
        old = _legacy(data)
        path = _write(tmp_path, data)
        new = parse_report("scoutsuite", path)
        if old is not None:
            assert _dump(new) == _dump(old)
            assert _dump(ScoutSuiteScanner.parse_report(path, strict=True)) == _dump(old)
        else:
            with pytest.raises(ReportParseError):
                ScoutSuiteScanner.parse_report(path, strict=True)


# ─────────────────────────────────────────────────────────────────────
# The fuzz harness no longer accepts any ScoutSuite parser error
# ─────────────────────────────────────────────────────────────────────


@pytest.fixture
def harness(monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.syspath_prepend(str(ROOT / "fuzz"))
    monkeypatch.setitem(sys.modules, "atheris", None)
    for name in [n for n in sys.modules if n == "_harness" or n.startswith("fuzz_")]:
        monkeypatch.delitem(sys.modules, name)
    import fuzz_scanner_reports

    return fuzz_scanner_reports


@pytest.mark.parametrize(
    "body",
    [
        b'{"services": "x"}',
        b'{"services": {"s3": {"findings": 1}}}',
        b'{"services": {"s3": {"findings": {"r": {"flagged_items": 1, "items": 1}}}}}',
        b'{"services": {"s3": {"findings": {"r": {"flagged_items": 1, "level": 1}}}}}',
        b'{"services": {"s3": {"findings": {"r": {"flagged_items": 1, "items": ["a"],'
        b' "rationale": 1}}}}}',
    ],
)
@pytest.mark.parametrize("prefix", [b"\x03", b"\x83"])
def test_harness_passes_scoutsuite_crash_inputs_without_a_gap(harness, prefix, body):
    assert harness.KNOWN_SCOUTSUITE_GAP_ERRORS == ()
    harness.TestOneInput(prefix + b"scoutsuite_results =\n" + body)


def test_harness_rejects_a_scoutsuite_parser_error(harness, monkeypatch):
    def boom(*_args, **_kwargs):
        raise AttributeError("a parser bug")

    monkeypatch.setattr(harness.ScoutSuiteScanner, "parse_report", staticmethod(boom))
    with pytest.raises(AttributeError):
        harness.TestOneInput(b'\x83scoutsuite_results =\n{"services": "x"}')
