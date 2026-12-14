"""Scanner reports of the wrong shape must not crash ``cloudg ingest`` (W11).

The W9 fuzzer found valid JSON that stopped the Checkov, Trivy and Prowler
OCSF parsers with an AttributeError or TypeError. These tests pin each of
those cases in the default mode (the entry is skipped) and in strict mode
(``ReportParseError`` naming the field), check that the well-formed parts
of a report still parse exactly as before, and feed the fuzz corpus and
random JSON shapes to every parser.
"""

from __future__ import annotations

import json
import logging
import random
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from cloudg.exceptions import ReportParseError, ScannerOutputError
from cloudg.ingest import parse_report
from cloudg.normaliser import prowler_check_id
from cloudg.scanners._shape import is_text, object_entries, walkable
from cloudg.scanners.checkov import CheckovScanner
from cloudg.scanners.prowler import ProwlerScanner
from cloudg.scanners.prowler_ocsf import ocsf_check_id, parse_ocsf_record
from cloudg.scanners.trivy import TrivyScanner
from cloudg.schema.models import Severity

ROOT = Path(__file__).resolve().parent.parent
CORPUS = ROOT / "fuzz" / "corpus" / "scanner_reports"

GOOD_CHECK = {
    "check_id": "CKV_AWS_19",
    "check_name": "Ensure S3 bucket has server-side encryption enabled",
    "severity": "HIGH",
    "resource": "aws_s3_bucket.data",
    "file_path": "/main.tf",
    "file_line_range": [1, 10],
    "guideline": "https://docs.example/ckv-aws-19",
}

GOOD_VULN = {
    "VulnerabilityID": "CVE-2024-0001",
    "PkgName": "openssl",
    "InstalledVersion": "1.0",
    "FixedVersion": "1.1",
    "Severity": "CRITICAL",
}

OCSF_FAIL = {
    "class_uid": 2004,
    "status_code": "FAIL",
    "severity": "High",
    "metadata": {"event_code": "iam_root_mfa_enabled"},
    "finding_info": {
        "uid": "prowler-aws-iam_root_mfa_enabled-123456789012-us-east-1-abc",
        "title": "Root MFA",
    },
    "resources": [{"uid": "arn:aws:iam::123456789012:root"}],
}


def _write(tmp_path: Path, name: str, data: Any) -> str:
    path = tmp_path / name
    path.write_text(data if isinstance(data, str) else json.dumps(data))
    return str(path)


def _checkov(tmp_path: Path, data: Any) -> str:
    return _write(tmp_path, "results_json.json", data)


def _trivy(tmp_path: Path, data: Any) -> str:
    return _write(tmp_path, "trivy.json", data)


def _prowler(tmp_path: Path, records: list[Any]) -> str:
    return _write(tmp_path, "out.ocsf.json", records)


def _view(findings: list[Any]) -> list[dict[str, Any]]:
    """Findings without the fields that differ on every parse (id, time)."""
    return [f.model_dump(exclude={"id", "detected_at"}) for f in findings]


def _block(*checks: Any) -> dict[str, Any]:
    return {"check_type": "terraform", "results": {"failed_checks": list(checks)}}


# ─────────────────────────────────────────────────────────────────────
# Shape helpers
# ─────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("value", "expected"),
    [([1, {}], [1, {}]), ([], []), ("", []), ({}, []), ("x", None), ({"a": 1}, None)]
    + [(None, None), (0, None), (True, None), (2.5, None)],
)
def test_object_entries(value, expected):
    assert object_entries(value) == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [([], True), ("abc", True), ({"a": 1}, True), (None, False), (3, False), (False, False)],
)
def test_walkable(value, expected):
    assert walkable(value) is expected


def test_is_text():
    assert is_text("") and is_text("x")
    assert not any(is_text(v) for v in (None, 1, [], {}, b"x"))


# ─────────────────────────────────────────────────────────────────────
# Checkov
# ─────────────────────────────────────────────────────────────────────


def test_checkov_report_that_is_a_list_of_numbers_is_skipped(tmp_path, caplog):
    path = _checkov(tmp_path, [1])
    with caplog.at_level(logging.WARNING, logger="cloudg.scanners.checkov"):
        assert parse_report("checkov", path) == []
    assert "a framework result is not an object" in caplog.text


def test_checkov_report_that_is_a_list_of_numbers_raises_in_strict_mode(tmp_path):
    path = _checkov(tmp_path, [1])
    with pytest.raises(ReportParseError, match="a framework result is not an object") as info:
        CheckovScanner.parse_report(path, strict=True)
    assert info.value.path == path
    assert str(info.value).startswith("checkov: malformed report:")


def test_checkov_check_id_list_skips_only_that_check(tmp_path):
    bad = {**GOOD_CHECK, "check_id": ["CKV_AWS_1"]}
    path = _checkov(tmp_path, [1, _block(bad, GOOD_CHECK)])
    findings = parse_report("checkov", path)
    assert [f.source_finding_id for f in findings] == ["CKV_AWS_19"]
    assert findings[0].severity is Severity.HIGH


def test_checkov_check_id_list_raises_in_strict_mode(tmp_path):
    path = _checkov(tmp_path, _block({**GOOD_CHECK, "check_id": ["CKV_AWS_1"]}))
    with pytest.raises(ReportParseError, match="'check_id' of a failed check is not a string"):
        CheckovScanner.parse_report(path, strict=True)


@pytest.mark.parametrize(
    ("block", "message"),
    [
        ({"results": "x"}, "'results' is not an object"),
        ({"results": None}, "'results' is not an object"),
        ({"results": {"failed_checks": 3}}, "'results.failed_checks' is not a list"),
        ({"results": {"failed_checks": "abc"}}, "'results.failed_checks' is not a list"),
        ({"results": {"failed_checks": {"k": {}}}}, "'results.failed_checks' is not a list"),
        (_block(7), "a failed check is not an object"),
        (_block({**GOOD_CHECK, "check_name": None}), "'check_name' of a failed check"),
        (_block({**GOOD_CHECK, "resource": 5}), "'resource' of a failed check"),
        (_block({**GOOD_CHECK, "guideline": {"url": "x"}}), "'guideline' of a failed check"),
    ],
)
def test_checkov_malformed_parts(tmp_path, block, message):
    path = _checkov(tmp_path, [block, _block(GOOD_CHECK)])
    assert [f.source_finding_id for f in parse_report("checkov", path)] == ["CKV_AWS_19"]
    with pytest.raises(ReportParseError, match=message):
        CheckovScanner.parse_report(path, strict=True)


@pytest.mark.parametrize(
    "block",
    [
        {"results": {"failed_checks": ""}},
        {"results": {"failed_checks": {}}},
        {"results": {}},
        {},
        _block({**GOOD_CHECK, "guideline": 0}),
        _block({**GOOD_CHECK, "guideline": []}),
        _block({**GOOD_CHECK, "severity": ["HIGH"]}),
        _block({**GOOD_CHECK, "file_path": 3, "file_line_range": {"a": 1}}),
    ],
)
def test_checkov_shapes_that_always_parsed_still_parse_in_strict_mode(tmp_path, block):
    """Values that never raised are not malformed: strict mode accepts them."""
    path = _checkov(tmp_path, block)
    strict = CheckovScanner.parse_report(path, strict=True)
    assert _view(strict) == _view(parse_report("checkov", path))


def test_checkov_falsy_guideline_keeps_the_default_remediation(tmp_path):
    path = _checkov(tmp_path, _block({**GOOD_CHECK, "guideline": 0, "severity": ["HIGH"]}))
    (finding,) = CheckovScanner.parse_report(path, strict=True)
    assert finding.remediation == "See Checkov check CKV_AWS_19"
    assert finding.severity is Severity.MEDIUM


def test_checkov_top_level_scalar_is_still_an_empty_report(tmp_path):
    """A report that is a number never raised; it still gives no findings."""
    path = _checkov(tmp_path, 1)
    assert CheckovScanner.parse_report(path, strict=True) == []


def test_checkov_run_output_records_the_problem(caplog):
    scanner = CheckovScanner()
    assert scanner._parse_output("[1]") == []
    assert isinstance(scanner.failures[0], ScannerOutputError)
    assert not isinstance(scanner.failures[0], ReportParseError)
    assert scanner.errors == []


def test_checkov_run_output_raises_scanner_output_error_when_strict():
    with pytest.raises(ScannerOutputError, match="framework result") as info:
        CheckovScanner(strict=True)._parse_output("[1]")
    assert not isinstance(info.value, ReportParseError)


# ─────────────────────────────────────────────────────────────────────
# Trivy
# ─────────────────────────────────────────────────────────────────────


def _trivy_report(results: Any, artifact_type: str = "container_image") -> dict[str, Any]:
    return {"ArtifactName": "app:1", "ArtifactType": artifact_type, "Results": results}


@pytest.mark.parametrize("artifact_type", ["container_image", "filesystem"])
def test_trivy_results_string_is_skipped(tmp_path, caplog, artifact_type):
    path = _trivy(tmp_path, _trivy_report("x", artifact_type))
    with caplog.at_level(logging.WARNING, logger="cloudg.scanners.trivy"):
        assert parse_report("trivy", path) == []
    assert "'Results' is not a list" in caplog.text


@pytest.mark.parametrize("artifact_type", ["container_image", "filesystem"])
def test_trivy_results_string_raises_in_strict_mode(tmp_path, artifact_type):
    path = _trivy(tmp_path, _trivy_report("x", artifact_type))
    with pytest.raises(ReportParseError, match="'Results' is not a list") as info:
        TrivyScanner.parse_report(path, strict=True)
    assert info.value.path == path
    assert str(info.value).startswith("trivy: malformed report for app:1:")


@pytest.mark.parametrize("artifact_type", ["container_image", "filesystem"])
def test_trivy_results_holding_a_number_skips_that_entry(tmp_path, artifact_type):
    good = {"Target": "t", "Type": "debian", "Vulnerabilities": [GOOD_VULN]}
    path = _trivy(tmp_path, _trivy_report([1, good], artifact_type))
    assert [f.source_finding_id for f in parse_report("trivy", path)] == ["CVE-2024-0001"]
    with pytest.raises(ReportParseError, match="an entry of 'Results' is not an object"):
        TrivyScanner.parse_report(path, strict=True)


@pytest.mark.parametrize("results", [3, None, True, {"Target": "t"}])
def test_trivy_results_of_other_wrong_types(tmp_path, results):
    path = _trivy(tmp_path, _trivy_report(results))
    assert parse_report("trivy", path) == []
    with pytest.raises(ReportParseError, match="'Results' is not a list"):
        TrivyScanner.parse_report(path, strict=True)


@pytest.mark.parametrize(
    ("artifact_type", "key"),
    [
        ("container_image", "Vulnerabilities"),
        ("container_image", "Secrets"),
        ("filesystem", "Misconfigurations"),
        ("filesystem", "Secrets"),
    ],
)
def test_trivy_unwalkable_list_skips_only_that_list(tmp_path, artifact_type, key):
    result = {"Target": "t", "Type": "debian", "Vulnerabilities": [GOOD_VULN], key: None}
    if key == "Vulnerabilities":
        result["Secrets"] = [{"RuleID": "aws-key", "Match": "AKIA"}]
    path = _trivy(tmp_path, _trivy_report([result], artifact_type))
    findings = parse_report("trivy", path)
    assert len(findings) == 1
    with pytest.raises(ReportParseError, match=f"'{key}' of a result is not a list"):
        TrivyScanner.parse_report(path, strict=True)


@pytest.mark.parametrize(
    "results",
    [
        "",
        {},
        [],
        [{"Target": "t"}],
        [{"Vulnerabilities": "abc", "Secrets": {"k": 1}}],
        [{"Vulnerabilities": [1, "x", GOOD_VULN]}],
    ],
)
def test_trivy_shapes_that_always_parsed_still_parse_in_strict_mode(tmp_path, results):
    """Entries the per-item parsers already skip are not malformed reports."""
    path = _trivy(tmp_path, _trivy_report(results, "filesystem"))
    strict = TrivyScanner.parse_report(path, strict=True)
    assert _view(strict) == _view(parse_report("trivy", path))


def test_trivy_image_report_ignores_misconfigurations_it_never_read(tmp_path):
    results = [{"Target": "t", "Misconfigurations": 5, "Vulnerabilities": [GOOD_VULN]}]
    path = _trivy(tmp_path, _trivy_report(results))
    assert len(TrivyScanner.parse_report(path, strict=True)) == 1


def test_trivy_run_output_that_is_not_an_object():
    scanner = TrivyScanner()
    assert scanner._parse_output("[1]", "img") == []
    assert scanner._parse_fs_output("7", "dir") == []
    assert [type(f) for f in scanner.failures] == [ScannerOutputError, ScannerOutputError]
    with pytest.raises(ScannerOutputError, match="not a Trivy JSON report"):
        TrivyScanner(strict=True)._parse_output("[1]", "img")


# ─────────────────────────────────────────────────────────────────────
# Prowler OCSF
# ─────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "value", [{"a": 1}, ["prowler-aws-iam_x-1"], 5, True, 2.5, {"uid": "prowler-iam_x"}]
)
def test_prowler_check_id_of_a_value_that_is_not_text(value):
    assert prowler_check_id(value) == ""


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("prowler-aws-iam_root_mfa_enabled-123-us-east-1-h", "iam_root_mfa_enabled"),
        ("prowler-iam_root_mfa_enabled-123-us-east-1-h", "iam_root_mfa_enabled"),
        ("  prowler-iam_x-1 ", "iam_x"),
        ("iam_root_mfa_enabled", ""),
        ("", ""),
        (None, ""),
    ],
)
def test_prowler_check_id_of_text_is_unchanged(value, expected):
    assert prowler_check_id(value) == expected


def _uid_record(status: str, uid: Any, event_code: str | None = None) -> dict[str, Any]:
    record = {**OCSF_FAIL, "status_code": status, "finding_info": {"uid": uid, "title": "T"}}
    record["metadata"] = {"event_code": event_code} if event_code else {}
    return record


@pytest.mark.parametrize("strict", [False, True])
def test_ocsf_failing_record_with_object_uid_is_skipped(tmp_path, strict):
    path = _prowler(tmp_path, [_uid_record("FAIL", {"a": 1}), OCSF_FAIL])
    findings = ProwlerScanner.parse_report(path, strict=strict)
    assert [f.source_finding_id for f in findings] == [OCSF_FAIL["finding_info"]["uid"]]


@pytest.mark.parametrize("strict", [False, True])
def test_ocsf_passing_record_with_object_uid_names_no_check(tmp_path, strict):
    path = _prowler(tmp_path, [_uid_record("PASS", {"a": 1}), OCSF_FAIL])
    findings = ProwlerScanner.parse_report(path, strict=strict)
    assert len(findings) == 1
    assert findings.passed_checks == set()


def test_ocsf_passing_record_with_object_uid_but_an_event_code(tmp_path):
    path = _prowler(tmp_path, [_uid_record("PASS", {"a": 1}, "s3_bucket_versioning")])
    assert ProwlerScanner.parse_report(path).passed_checks == {"s3_bucket_versioning"}


def test_ocsf_default_mode_through_ingest(tmp_path):
    path = _prowler(tmp_path, [_uid_record("PASS", [1]), _uid_record("FAIL", 7), OCSF_FAIL])
    assert len(parse_report("prowler", path)) == 1


def test_parse_ocsf_record_names_the_uid_field():
    with pytest.raises(ReportParseError, match="'finding_info.uid' is not a string"):
        parse_ocsf_record(_uid_record("FAIL", {"a": 1}), {}, {})


def test_ocsf_object_uid_with_an_event_code_still_gives_a_finding():
    """The check comes from ``metadata.event_code``; this never raised."""
    finding = parse_ocsf_record(_uid_record("FAIL", {"a": 1}, "iam_x"), {}, {})
    assert finding is not None
    assert finding.source_finding_id.startswith("prowler-iam_x-unknown-global-")


@pytest.mark.parametrize("uid", [{}, [], 0, False, None, ""])
def test_ocsf_empty_uid_of_any_type_reads_as_missing(uid):
    record = _uid_record("FAIL", uid)
    assert ocsf_check_id(record) == ""
    assert parse_ocsf_record(record, {}, {}) is not None


def test_asff_passed_record_with_object_generator_id(tmp_path):
    record = {
        "Id": "prowler-aws-s3_bucket_versioning-1-eu-west-1-d",
        "GeneratorId": {"a": 1},
        "Compliance": {"Status": "PASSED"},
    }
    path = _write(tmp_path, "asff.json", [record])
    assert ProwlerScanner.parse_report(path, strict=True).passed_checks == {"s3_bucket_versioning"}


# ─────────────────────────────────────────────────────────────────────
# Command line: no traceback, the exit code of a report with no findings
# ─────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("option", "name", "data"),
    [
        ("--checkov", "results_json.json", [1]),
        ("--checkov", "results_json.json", _block({**GOOD_CHECK, "check_id": ["x"]})),
        ("--trivy", "trivy.json", {"Results": "x"}),
        ("--trivy", "trivy.json", {"Results": [1]}),
        ("--prowler", "p.ocsf.json", [_uid_record("PASS", {"a": 1})]),
    ],
)
def test_cli_ingest_does_not_crash(tmp_path, option, name, data):
    from click.testing import CliRunner

    from cloudg.cli import cli

    report = _write(tmp_path, name, data)
    res = CliRunner().invoke(
        cli, ["ingest", option, report, "-o", str(tmp_path / "out"), "--format", "json"]
    )
    assert res.exception is None, res.output
    assert res.exit_code == 0


# ─────────────────────────────────────────────────────────────────────
# Property test: the fuzz corpus and random JSON shapes
# ─────────────────────────────────────────────────────────────────────

PARSERS = {
    "checkov": (CheckovScanner, "results_json.json"),
    "trivy": (TrivyScanner, "trivy.json"),
    "prowler": (ProwlerScanner, "p.ocsf.json"),
}

#: Keys the parsers read, so random objects reach past the top level
KEYS = {
    "checkov": [
        "check_type",
        "results",
        "failed_checks",
        "check_id",
        "check_name",
        "severity",
        "resource",
        "file_path",
        "file_line_range",
        "guideline",
    ],
    "trivy": [
        "ArtifactType",
        "ArtifactName",
        "Results",
        "Target",
        "Type",
        "Vulnerabilities",
        "Misconfigurations",
        "Secrets",
        "Severity",
        "VulnerabilityID",
        "PkgName",
        "Description",
        "CVSS",
        "ID",
        "RuleID",
        "Match",
    ],
    "prowler": [
        "class_uid",
        "finding_info",
        "uid",
        "title",
        "metadata",
        "event_code",
        "status_code",
        "status",
        "severity",
        "resources",
        "cloud",
        "unmapped",
        "compliance",
        "Findings",
        "Compliance",
        "Status",
        "GeneratorId",
        "Id",
        "Resources",
    ],
}

LEAVES = [None, True, 0, 1, 2.5, "", "x", "FAIL", "PASS", "HIGH", "container_image", [], {}]
LEAVES += ["prowler-aws-iam_x-1-eu-west-1-h"]


def _shape(rnd: random.Random, keys: list[str], depth: int = 0) -> Any:
    roll = rnd.random()
    if depth > 3 or roll < 0.35:
        return rnd.choice(LEAVES)
    if roll < 0.6:
        return [_shape(rnd, keys, depth + 1) for _ in range(rnd.randint(0, 3))]
    return {rnd.choice(keys): _shape(rnd, keys, depth + 1) for _ in range(rnd.randint(0, 6))}


def _mutate(rnd: random.Random, value: Any, keys: list[str]) -> Any:
    """``value`` with some of its nested values swapped for random shapes."""
    if rnd.random() < 0.15:
        return _shape(rnd, keys, 2)
    if isinstance(value, dict):
        return {k: _mutate(rnd, v, keys) for k, v in value.items()}
    if isinstance(value, list):
        return [_mutate(rnd, v, keys) for v in value]
    return value


def _corpus_reports() -> Iterator[tuple[str, str]]:
    """(scanner, report text) of every Checkov, Trivy and Prowler fuzz seed."""
    for seed in sorted(CORPUS.iterdir()):
        tool = seed.name.split("-")[0]
        if tool in PARSERS:
            yield tool, seed.read_bytes()[1:].decode()


def _assert_parsers_hold(tmp_path: Path, tool: str, text: str) -> None:
    """Default mode raises nothing; strict mode raises ReportParseError at most."""
    scanner, name = PARSERS[tool]
    path = _write(tmp_path, name, text)
    findings = parse_report(tool, path)
    for finding in findings:
        assert isinstance(prowler_check_id(finding.source_finding_id), str)
    try:
        scanner.parse_report(path, strict=True)
    except ReportParseError:
        pass


def test_fuzz_corpus_seeds_parse(tmp_path):
    seeds = list(_corpus_reports())
    assert {tool for tool, _ in seeds} == set(PARSERS)
    for tool, text in seeds:
        _assert_parsers_hold(tmp_path, tool, text)


@pytest.mark.parametrize("tool", sorted(PARSERS))
def test_random_json_shapes_only_raise_report_parse_error(tmp_path, tool):
    rnd = random.Random(f"w11-{tool}")
    keys = KEYS[tool]
    for _ in range(400):
        _assert_parsers_hold(tmp_path, tool, json.dumps(_shape(rnd, keys)))


@pytest.mark.parametrize("tool", sorted(PARSERS))
def test_mutated_corpus_seeds_only_raise_report_parse_error(tmp_path, tool):
    rnd = random.Random(f"w11-mutate-{tool}")
    keys = KEYS[tool]
    seeds = [text for name, text in _corpus_reports() if name == tool]
    for _ in range(150):
        text = rnd.choice(seeds)
        lines = [line for line in text.splitlines() if line.strip()]
        if tool == "prowler" and not text.lstrip().startswith("["):
            docs = [_mutate(rnd, json.loads(line), keys) for line in lines]
            _assert_parsers_hold(tmp_path, tool, "\n".join(json.dumps(d) for d in docs))
        else:
            _assert_parsers_hold(tmp_path, tool, json.dumps(_mutate(rnd, json.loads(text), keys)))


# ─────────────────────────────────────────────────────────────────────
# The fuzz harness no longer accepts any parser error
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
    "data",
    [
        b"\x01[1]",
        b"\x81[1]",
        b'\x01{"results": {"failed_checks": [{"check_id": ["x"]}]}}',
        b'\x81{"results": {"failed_checks": [{"check_id": ["x"]}]}}',
        b'\x02{"Results": "x"}',
        b'\x82{"Results": "x"}',
        b'\x02{"Results": [1]}',
        b'\x82{"Results": [1]}',
        b'\x00[{"class_uid": 1, "status_code": "PASS", "finding_info": {"uid": {"a": 1}}}]',
        b'\x80[{"class_uid": 1, "status_code": "FAIL", "finding_info": {"uid": {"a": 1}}}]',
    ],
)
def test_harness_passes_the_w9_crash_inputs_without_a_gap(harness, data):
    assert harness.KNOWN_GAP_ERRORS == ()
    harness.TestOneInput(data)


def test_harness_still_rejects_a_parser_error(harness, monkeypatch):
    def boom(*_args, **_kwargs):
        raise AttributeError("a parser bug")

    monkeypatch.setattr(harness.CheckovScanner, "parse_report", staticmethod(boom))
    with pytest.raises(AttributeError):
        harness.TestOneInput(b"\x81[1]")
