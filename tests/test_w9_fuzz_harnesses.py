"""The atheris fuzz harnesses in fuzz/ import and run without atheris.

The fuzz workflow (.github/workflows/fuzz.yml) is the only place atheris is
installed. Everywhere else the harnesses must still import, so these tests
replay each seed corpus through its ``TestOneInput`` on every test run: a
parser change that breaks a harness, or a seed that now trips an
assertion, fails here first. The negative tests check that each harness's
assertions really catch the bug class it exists for.
"""

from __future__ import annotations

import importlib
import re
import sys
from collections.abc import Iterator
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parent.parent
FUZZ_DIR = ROOT / "fuzz"
CORPUS_DIR = FUZZ_DIR / "corpus"
TARGETS = ("csv_cells", "iam_policy", "ports", "scanner_reports", "schema_version")


def _forget_harnesses() -> None:
    """Drop cached harness modules so each test imports them afresh."""
    for name in list(sys.modules):
        if name == "_harness" or name.startswith("fuzz_"):
            del sys.modules[name]


@pytest.fixture
def load(monkeypatch: pytest.MonkeyPatch) -> Iterator:
    """Import a harness by target name, with ``import atheris`` failing."""
    monkeypatch.syspath_prepend(str(FUZZ_DIR))
    # None in sys.modules makes `import atheris` raise ImportError, the same
    # as a machine without it, even where atheris happens to be installed
    monkeypatch.setitem(sys.modules, "atheris", None)
    _forget_harnesses()

    def _load(target: str) -> ModuleType:
        return importlib.import_module(f"fuzz_{target}")

    yield _load
    _forget_harnesses()


def _seeds(target: str) -> list[Path]:
    return sorted(p for p in (CORPUS_DIR / target).iterdir() if p.is_file())


# ── Layout ──


def test_every_target_has_a_harness_and_seeds():
    for target in TARGETS:
        assert (FUZZ_DIR / f"fuzz_{target}.py").is_file(), target
        assert _seeds(target), f"no seed corpus for {target}"


def test_workflow_fuzzes_every_target():
    workflow = (ROOT / ".github" / "workflows" / "fuzz.yml").read_text()
    match = re.search(r"target: \[([^\]]*)\]", workflow)
    assert match is not None
    assert sorted(t.strip() for t in match.group(1).split(",")) == sorted(TARGETS)


def test_scorecard_detects_atheris():
    # Scorecard's Fuzzing check matches the regex `import atheris` line by
    # line in *.py files (checks/raw/fuzzing.go in ossf/scorecard)
    text = (FUZZ_DIR / "_harness.py").read_text()
    assert any(re.search(r"import atheris", line) for line in text.splitlines())


# ── Import and replay without atheris ──


def test_harness_reports_no_atheris(load):
    harness = load("ports")
    plumbing = sys.modules["_harness"]
    assert plumbing.HAVE_ATHERIS is False
    assert callable(harness.TestOneInput)


def test_main_without_atheris_exits_with_install_hint(load):
    load("ports")
    plumbing = sys.modules["_harness"]
    with pytest.raises(SystemExit, match="requirements.txt"):
        plumbing.main(lambda data: None, ["fuzz_ports.py"])


@pytest.mark.parametrize(
    ("target", "seed"),
    [(t, p.name) for t in TARGETS for p in _seeds(t)],
)
def test_seed_corpus_replays_cleanly(load, target, seed):
    harness = load(target)
    harness.TestOneInput((CORPUS_DIR / target / seed).read_bytes())


@pytest.mark.parametrize("target", TARGETS)
def test_empty_and_garbage_input(load, target):
    harness = load(target)
    for data in (b"", b"\x00", b"\xff" * 64, b"\x00\x00\x00", "é€😀".encode()):
        harness.TestOneInput(data)


# ── Helpers ──


def test_split_pads_missing_parts(load):
    load("ports")
    plumbing = sys.modules["_harness"]
    assert plumbing.split(b"a\x00b", 3) == [b"a", b"b", b""]
    assert plumbing.split(b"a\x00b\x00c\x00d", 3) == [b"a", b"b", b"c\x00d"]
    assert plumbing.text(b"ok\xff") == "ok�"


# ── Negative: the assertions catch the bug each harness looks for ──


def test_ports_harness_catches_an_invalid_range(load, monkeypatch):
    harness = load("ports")
    monkeypatch.setattr(harness, "parse_port_ranges", lambda *_: [(10, 5)])
    with pytest.raises(AssertionError):
        harness.TestOneInput(b"22\x00tcp\x00x")


def test_csv_harness_catches_a_formula_cell(load, monkeypatch):
    harness = load("csv_cells")
    monkeypatch.setattr(harness.CSVExporter, "_cell", staticmethod(lambda v: "=HYPERLINK()"))
    with pytest.raises(AssertionError):
        harness.TestOneInput(b"title")


def test_schema_harness_catches_a_stamp_left_in(load, monkeypatch):
    harness = load("schema_version")
    # A reader that hands the stamp back to the caller breaks the contract
    monkeypatch.setattr(harness.OUTPUT_SCHEMA, "read", lambda doc, source: doc)
    with pytest.raises(AssertionError):
        harness.TestOneInput(b'{"schema_version": "1.0", "a": 1}')


def test_iam_harness_catches_a_wildcard_grant_target(load, monkeypatch):
    harness = load("iam_policy")
    monkeypatch.setattr(harness, "_grant_target", lambda resource: "arn:aws:s3:::*")
    doc = b'{"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "arn:aws:s3:::b"}]}'
    with pytest.raises(AssertionError):
        harness.TestOneInput(doc)


def test_iam_harness_skips_documents_iam_would_reject(load, monkeypatch):
    harness = load("iam_policy")
    monkeypatch.setattr(harness, "_grant_target", lambda resource: "arn:aws:s3:::*")
    # "Action": 1 is outside the policy grammar, so the helpers never see it
    harness.TestOneInput(b'{"Statement": [{"Effect": "Allow", "Action": 1, "Resource": "x"}]}')


@pytest.mark.parametrize(
    "data",
    [b"\x01[1]", b"\x81[1]", b'\x82{"Results": "x"}', b'\x02{"Results": "x"}'],
)
def test_scanner_harness_accepts_the_known_parser_gaps(load, data):
    harness = load("scanner_reports")
    # The Checkov and Trivy gaps are fixed (W11), and ScoutSuite's (W13)
    assert harness.KNOWN_GAP_ERRORS == ()
    assert harness.KNOWN_SCOUTSUITE_GAP_ERRORS == ()
    harness.TestOneInput(data)  # Checkov and Trivy, default and strict mode
    harness.TestOneInput(b'\x03scoutsuite_results =\n{"services": "x"}')
    harness.TestOneInput(b'\x83scoutsuite_results =\n{"services": "x"}')


def test_scanner_harness_checks_findings_after_the_parse(load, monkeypatch):
    harness = load("scanner_reports")

    def leak(_title):
        raise AttributeError("raised after the parse, not by it")

    monkeypatch.setattr(harness, "_normalise_title", leak)
    seed = (CORPUS_DIR / "scanner_reports" / "checkov").read_bytes()
    with pytest.raises(AttributeError):
        harness.TestOneInput(seed)


def test_scanner_harness_rejects_other_strict_errors(load, monkeypatch):
    harness = load("scanner_reports")

    def boom(*_args, **_kwargs):
        raise KeyError("not a ReportParseError")

    monkeypatch.setattr(harness.TrivyScanner, "parse_report", staticmethod(boom))
    with pytest.raises(KeyError):
        harness.TestOneInput(b"\x82{}")
