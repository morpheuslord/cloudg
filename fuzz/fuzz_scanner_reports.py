"""Fuzz the scanner report parsers behind ``cloudg ingest``.

``cloudg ingest`` and the MCP server's ingest tool read Prowler (ASFF and
OCSF), Checkov, Trivy and ScoutSuite reports that cloudg did not write,
so their content is untrusted. The first input byte picks the scanner and
the rest is written as that scanner's report file. In the default mode a
malformed report is skipped, never raised; in strict mode it may only
raise ``ReportParseError``. The finding titles and ids then go through the
normaliser's cross-scanner matching helpers.

This harness found that valid JSON of the wrong shape (``[1]`` as a
Checkov report, ``{"Results": "x"}`` for Trivy, a Checkov ``check_id``
that is a list, a Prowler OCSF ``finding_info.uid`` that is an object,
``{"services": "x"}`` for ScoutSuite) raised ``AttributeError`` or
``TypeError`` from the parsers. They all check shapes now (W11 for
Checkov, Trivy and Prowler, W13 for ScoutSuite), so ``KNOWN_GAP_ERRORS``
and ``KNOWN_SCOUTSUITE_GAP_ERRORS`` are both empty and any such error
fails the run, as do hangs, runaway memory, and findings that break the
checks below.
"""

from __future__ import annotations

import atexit
import shutil
import sys
import tempfile
from pathlib import Path

from _harness import check, instrumented, main

with instrumented():
    from cloudg.exceptions import ReportParseError
    from cloudg.ingest import parse_report
    from cloudg.normaliser import _normalise_title, prowler_check_id
    from cloudg.scanners.checkov import CheckovScanner
    from cloudg.scanners.prowler import ProwlerScanner
    from cloudg.scanners.scoutsuite import ScoutSuiteScanner
    from cloudg.scanners.trivy import TrivyScanner
    from cloudg.schema.models import Finding

#: Scanner name, its parser class and the file name its report is found under
REPORTS = (
    ("prowler", ProwlerScanner, "prowler-output.ocsf.json"),
    ("checkov", CheckovScanner, "results_json.json"),
    ("trivy", TrivyScanner, "trivy-report.json"),
    ("scoutsuite", ScoutSuiteScanner, "scoutsuite_results_fuzz.js"),
)

#: Errors the parsers are known to raise on a report of the wrong shape
#: (see the module docstring)
KNOWN_GAP_ERRORS: tuple[type[Exception], ...] = ()

#: The same, for ScoutSuite reports only; empty since its parser checks
#: shapes too (W13). Kept so callers that name it still work.
KNOWN_SCOUTSUITE_GAP_ERRORS: tuple[type[Exception], ...] = ()

_workdir: Path | None = None


def _report_dir() -> Path:
    """One scratch directory per process, removed at exit."""
    global _workdir
    if _workdir is None:
        _workdir = Path(tempfile.mkdtemp(prefix="cloudg-fuzz-"))
        atexit.register(shutil.rmtree, _workdir, ignore_errors=True)
    return _workdir


def TestOneInput(data: bytes) -> None:  # noqa: N802 - the name atheris expects
    """Write the input as one scanner's report and parse it back."""
    if not data:
        return
    tool, scanner, filename = REPORTS[data[0] % len(REPORTS)]
    strict = bool(data[0] & 0x80)
    report = _report_dir() / filename
    report.write_bytes(data[1:])

    try:
        if strict:
            findings = scanner.parse_report(str(report), strict=True)
        else:
            findings = parse_report(tool, report)
    except ReportParseError:
        if not strict:
            raise
        return
    except KNOWN_GAP_ERRORS:
        return
    except KNOWN_SCOUTSUITE_GAP_ERRORS:
        if tool != "scoutsuite":
            raise
        return
    finally:
        report.unlink(missing_ok=True)

    for finding in findings:
        check(isinstance(finding, Finding))
        _normalise_title(finding.title)
        check(isinstance(prowler_check_id(finding.source_finding_id), str))


if __name__ == "__main__":
    main(TestOneInput, sys.argv)
