"""The Codacy clean-up of the fuzz harnesses, the identity model and the config.

None of these changes may alter behaviour, so each test pins what callers
see: the harnesses still fail with AssertionError (also under ``python -O``,
which is why they no longer use ``assert``), every IdentityEdgeKind value is
still its member's name, analysis_finding takes the same keywords as before,
and AnalysisConfig is still importable from cloudg.config.
"""

from __future__ import annotations

import ast
import importlib
import inspect
import logging
import subprocess
import sys
import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest

import cloudg.config as config_module
import cloudg.config_analysis as config_analysis
from cloudg.config import AnalysisConfig, CloudGConfig
from cloudg.identity import model
from cloudg.identity.model import (
    IDENTITY_SOURCE_TOOL,
    PATHS_SOURCE_TOOL,
    IdentityEdgeKind,
    analysis_finding,
    analysis_finding_id,
)
from cloudg.schema.models import Finding, Severity

ROOT = Path(__file__).resolve().parent.parent
FUZZ_DIR = ROOT / "fuzz"
HARNESSES = sorted(FUZZ_DIR.glob("fuzz_*.py"))


# ── fuzz/_harness.check ──


@pytest.fixture
def harness(monkeypatch: pytest.MonkeyPatch) -> Iterator:
    """The shared harness plumbing, imported without atheris."""
    monkeypatch.syspath_prepend(str(FUZZ_DIR))
    monkeypatch.setitem(sys.modules, "atheris", None)
    monkeypatch.delitem(sys.modules, "_harness", raising=False)
    yield importlib.import_module("_harness")
    sys.modules.pop("_harness", None)


def test_check_passes_a_true_condition(harness) -> None:
    harness.check(True)
    harness.check([1], "context is ignored when the condition holds")


def test_check_raises_assertion_error_with_the_context(harness) -> None:
    with pytest.raises(AssertionError) as caught:
        harness.check(False, ("22", "tcp", [(10, 5)]))
    assert caught.value.args == (("22", "tcp", [(10, 5)]),)


def test_check_without_context_raises_a_bare_assertion_error(harness) -> None:
    with pytest.raises(AssertionError) as caught:
        harness.check(0)
    assert caught.value.args == ()


def test_check_still_fails_under_python_optimise() -> None:
    # The reason for the helper: ``python -O`` strips assert statements
    code = (
        "import sys; sys.modules['atheris'] = None\n"
        "from _harness import check\n"
        "try:\n    check(False)\nexcept AssertionError:\n    print('raised')\n"
    )
    out = subprocess.run(
        [sys.executable, "-O", "-c", code],
        cwd=FUZZ_DIR,
        capture_output=True,
        text=True,
        check=True,
    )
    assert out.stdout.strip() == "raised"


@pytest.mark.parametrize("path", HARNESSES, ids=lambda p: p.stem)
def test_harnesses_hold_no_assert_statements(path: Path) -> None:
    tree = ast.parse(path.read_text())
    asserts = [node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assert)]
    assert asserts == [], f"{path.name}: assert on lines {asserts}"


@pytest.mark.parametrize("path", HARNESSES, ids=lambda p: p.stem)
def test_harnesses_state_properties_with_check(path: Path) -> None:
    text = path.read_text()
    assert "from _harness import check," in text
    assert "check(" in text


def test_harness_plumbing_still_imports_atheris() -> None:
    # OpenSSF Scorecard finds the fuzzing by this import
    assert "import atheris" in (FUZZ_DIR / "_harness.py").read_text()


# ── IdentityEdgeKind ──

_KINDS = [
    "MEMBER_OF",
    "CAN_ASSUME",
    "CAN_IMPERSONATE",
    "CAN_CREATE_KEY",
    "CAN_PASS_ROLE",
    "CAN_DEPLOY_AS",
    "CAN_CONTROL_WORKLOAD",
    "RUNS_AS",
    "CAN_ADD_CREDENTIAL",
    "CAN_ADD_MEMBER",
    "CAN_GRANT_ROLE",
    "CAN_MODIFY_POLICY",
    "CAN_RESET_PASSWORD",
    "CAN_READ_SECRETS",
    "CAN_ELEVATE",
    "CAN_FEDERATE",
    "ADMIN_TO",
    "TRUSTS",
]


def test_every_edge_kind_value_is_its_name() -> None:
    for member in IdentityEdgeKind:
        assert member.value == member.name
        assert type(member.value) is str


def test_edge_kinds_keep_their_members_and_order() -> None:
    assert [m.value for m in IdentityEdgeKind] == _KINDS


def test_edge_kinds_still_behave_as_strings() -> None:
    assert IdentityEdgeKind("ADMIN_TO") is IdentityEdgeKind.ADMIN_TO
    assert IdentityEdgeKind.ADMIN_TO == "ADMIN_TO"
    assert f"{IdentityEdgeKind.ADMIN_TO.value}" == "ADMIN_TO"
    assert "_generate_next_value_" not in IdentityEdgeKind.__members__
    with pytest.raises(ValueError):
        IdentityEdgeKind("admin_to")


def test_edge_kind_values_are_not_string_literals() -> None:
    # A literal ``CAN_RESET_PASSWORD = "CAN_RESET_PASSWORD"`` reads as a
    # hard-coded password to bandit and gitleaks
    source = inspect.getsource(IdentityEdgeKind)
    tree = ast.parse(source)
    literal = [
        node.targets[0].id
        for node in ast.walk(tree)
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant)
    ]
    assert literal == []


# ── analysis_finding ──

_REQUIRED = {
    "rule": "CLOUDG-IAM-001",
    "key": "arn:aws:iam::123456789012:role/admin",
    "resource_id": "role-admin",
    "severity": Severity.HIGH,
    "title": "A title",
    "description": "A description",
}


def test_analysis_finding_defaults_are_unchanged() -> None:
    finding = analysis_finding(**_REQUIRED)
    namespace = uuid.uuid5(uuid.NAMESPACE_URL, "https://github.com/morpheuslord/cloudg#analysis")
    expected_id = str(uuid.uuid5(namespace, f"{_REQUIRED['rule']}|{_REQUIRED['key']}"))
    assert finding.id == expected_id
    assert finding.source_tool == IDENTITY_SOURCE_TOOL
    assert finding.source_finding_id == "CLOUDG-IAM-001"
    assert finding.resource_arn is None
    assert finding.evidence is None
    assert finding.remediation is None
    assert finding.resource_id == "role-admin"
    assert finding.severity == Severity.HIGH
    assert (finding.title, finding.description) == ("A title", "A description")


def test_analysis_finding_passes_every_optional_keyword_through() -> None:
    finding = analysis_finding(
        **_REQUIRED,
        source_tool=PATHS_SOURCE_TOOL,
        resource_arn="arn:aws:iam::123456789012:role/admin",
        evidence="the evidence",
        remediation="the fix",
    )
    assert finding.source_tool == PATHS_SOURCE_TOOL
    assert finding.resource_arn == "arn:aws:iam::123456789012:role/admin"
    assert finding.evidence == "the evidence"
    assert finding.remediation == "the fix"


def _finding_before(**kw: object) -> Finding:
    """analysis_finding as it was with the four options spelt out in its signature."""
    return Finding(
        id=analysis_finding_id(kw["rule"], kw["key"]),
        resource_id=kw["resource_id"],
        resource_arn=kw.get("resource_arn"),
        severity=kw["severity"],
        title=kw["title"],
        description=kw["description"],
        evidence=kw.get("evidence"),
        remediation=kw.get("remediation"),
        source_tool=kw.get("source_tool", IDENTITY_SOURCE_TOOL),
        source_finding_id=kw["rule"],
    )


@pytest.mark.parametrize(
    "options",
    [
        {},
        {"evidence": "e"},
        {"source_tool": PATHS_SOURCE_TOOL, "resource_arn": "arn:x:y:z:1:a"},
        {"remediation": "r", "resource_arn": None, "evidence": None},
    ],
)
def test_analysis_finding_matches_the_spelt_out_finding(options: dict) -> None:
    now = analysis_finding(**_REQUIRED, **options).model_dump(exclude={"detected_at"})
    before = _finding_before(**_REQUIRED, **options).model_dump(exclude={"detected_at"})
    assert now == before


def test_analysis_finding_rejects_an_unknown_keyword() -> None:
    with pytest.raises(TypeError, match="unexpected keyword argument 'severity_score'"):
        analysis_finding(**_REQUIRED, severity_score=3)


def test_analysis_finding_rejects_a_missing_required_keyword() -> None:
    required = dict(_REQUIRED)
    del required["title"]
    with pytest.raises(TypeError):
        analysis_finding(**required)


def test_analysis_finding_rejects_positional_arguments() -> None:
    with pytest.raises(TypeError):
        analysis_finding(*_REQUIRED.values())  # type: ignore[misc]


def test_analysis_finding_has_at_most_eight_parameters() -> None:
    assert len(inspect.signature(analysis_finding).parameters) <= 8


def test_analysis_finding_still_exported() -> None:
    assert "analysis_finding" in model.__all__


# ── AnalysisConfig ──


def test_analysis_config_is_still_importable_from_cloudg_config() -> None:
    assert config_module.AnalysisConfig is config_analysis.AnalysisConfig
    assert "AnalysisConfig" in config_module.__all__


def test_analysis_section_defaults_are_unchanged() -> None:
    analysis = CloudGConfig().analysis
    assert isinstance(analysis, AnalysisConfig)
    assert analysis.model_dump() == {
        "identity_paths": False,
        "attack_paths": False,
        "port_reachability": False,
        "exact_reachability": False,
        "known_accounts_file": None,
        "max_hops": 8,
        "top_k": 10,
    }
    assert analysis.enabled is False


def test_analysis_section_still_loads_and_validates() -> None:
    cfg = CloudGConfig.model_validate({"analysis": {"attack_paths": True, "max_hops": 4}})
    assert cfg.analysis.enabled is True
    assert cfg.analysis.max_hops == 4
    with pytest.raises(ValueError):
        CloudGConfig.model_validate({"analysis": {"max_hops": 0}})


def test_unknown_analysis_key_is_still_warned(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING, logger="cloudg.config"):
        CloudGConfig.model_validate({"analysis": {"attack_pathz": True}})
    assert "Unknown config key analysis.attack_pathz is ignored" in caplog.text
