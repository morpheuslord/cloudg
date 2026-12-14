"""ScoutSuite multi-cloud audit scanner wrapper.

A results file is JSON that cloudg did not write, so it can be valid JSON
of the wrong shape: ``services`` or a service's ``findings`` that is not an
object, a ``level`` that is not a string, ``items`` that is a number. Those
used to stop ``cloudg ingest`` with an AttributeError, TypeError or a
pydantic ValidationError (found by the W9 fuzzer,
``fuzz/fuzz_scanner_reports.py``). Each such part is now skipped with a
warning, or raised as ``ReportParseError`` in strict mode, the way W11
hardened the Checkov and Trivy parsers. Only values that used to raise are
treated as malformed, so every results file that parsed before gives the
same findings in the same order.
"""

from __future__ import annotations

import json
import logging
import shutil
import subprocess  # nosec B404 - runs the wrapped scanner CLIs with argv lists, never a shell
import tempfile
from pathlib import Path
from typing import Any, TypedDict, Unpack

from cloudg.exceptions import ScannerExecutionError
from cloudg.scanners._errors import ScannerErrorLog
from cloudg.scanners._shape import is_text, walkable
from cloudg.scanners.walk import ReportWalk
from cloudg.schema.models import Finding, Severity

logger = logging.getLogger(__name__)

_SEVERITY_MAP = {
    "danger": Severity.CRITICAL,
    "warning": Severity.HIGH,
    "caution": Severity.MEDIUM,
    "good": Severity.INFO,
}


# Compliance benchmark names in a ScoutSuite rule's ``compliance`` list
# (lower-case substring) to the framework name cloudg uses
_COMPLIANCE_MAP = {"cis": "CIS"}


def _compliance_frameworks(finding_data: dict[str, Any]) -> list[str]:
    """Frameworks named by a ScoutSuite finding's ``compliance`` entries.

    Entries look like ``{"name": "CIS Amazon Web Services Foundations",
    "version": "1.2.0", "reference": "1.3"}``. The finding's ``references``
    are documentation URLs, not frameworks, and are not used here.
    """
    frameworks: list[str] = []
    for entry in finding_data.get("compliance") or []:
        name = str(entry.get("name", "") if isinstance(entry, dict) else entry).lower()
        for needle, framework in _COMPLIANCE_MAP.items():
            if needle in name and framework not in frameworks:
                frameworks.append(framework)
    return frameworks


def _closing_brace(content: str) -> int:
    """Index of the ``}`` that ends the results object, or -1.

    Only whitespace, at most one ``;`` and more whitespace may follow it,
    so it is the last character left once those are stripped.
    """
    tail = content.rstrip()
    if tail.endswith(";"):
        tail = tail[:-1].rstrip()
    return len(tail) - 1 if tail.endswith("}") else -1


def _results_json(content: str) -> str | None:
    """The JSON object of a ``scoutsuite_results = {...};`` file, or None.

    Gives what ``re.search(r"=\\s*({.*})\\s*;?\\s*$", content, re.DOTALL)``
    captured: the object from the ``{`` after the first ``=`` that has one
    (whitespace between them allowed) to the closing ``}`` at the end.
    That search retried the greedy ``.*`` from every ``=`` it met, so a
    hostile results file full of ``={`` with no closing brace took time in
    the square of its size (a few megabytes kept ``cloudg ingest`` and the
    MCP ``ingest_reports`` tool busy for minutes). This scan reads each
    character a bounded number of times.
    """
    end = _closing_brace(content)
    pos = content.find("=")
    while 0 <= pos < end:
        brace = pos + 1
        while brace < end and content[brace].isspace():
            brace += 1
        if content[brace] == "{":
            return content[brace : end + 1]
        pos = content.find("=", brace)
    return None


class ScoutSuiteSettings(TypedDict, total=False):
    """Keyword-only settings of :class:`ScoutSuiteScanner` (all optional).

    ``timeout_seconds`` is how long ScoutSuite may run (default 3600).
    ``env`` adds environment variables (for example resolved AWS
    credentials) to the process. ``regions`` limits an AWS scan
    (``--regions``); None, empty or ["ALL"] scans every region, and a
    ``--regions`` in ``extra_args`` wins. ``strict`` raises a
    :class:`~cloudg.exceptions.ScannerError` on the first failure instead
    of recording it (default False).
    """

    timeout_seconds: int
    env: dict[str, str] | None
    regions: list[str] | None
    strict: bool


class ScoutSuiteScanner(ScannerErrorLog):
    """Wraps ScoutSuite CLI: runs `scout` and parses the results JS file.

    ScoutSuite produces a `scoutsuite_results.js` file containing a JSON
    object assigned to a JS variable. We strip the variable assignment
    and parse the JSON. With ``strict=True`` a failure raises a
    :mod:`cloudg.exceptions` ``ScannerError`` instead of being recorded.
    """

    scanner_name = "scoutsuite"
    executable = "scout"
    install_hint = "pip install scoutsuite"

    def __init__(
        self,
        provider: str = "aws",
        profile: str | None = None,
        report_dir: str | None = None,
        extra_args: list[str] | None = None,
        **settings: Unpack[ScoutSuiteSettings],
    ) -> None:
        """Set up a ScoutSuite run. ``report_dir`` defaults to a fresh temp
        directory and ``extra_args`` are appended to the ``scout`` command.
        The other settings are keyword-only, see :class:`ScoutSuiteSettings`.

        Raises:
            TypeError: an unknown setting is passed.
        """
        unknown = set(settings) - ScoutSuiteSettings.__optional_keys__
        if unknown:
            raise TypeError(
                f"ScoutSuiteScanner got unexpected settings: {', '.join(sorted(unknown))}"
            )
        self._provider = provider
        self._profile = profile
        self._report_dir = report_dir or tempfile.mkdtemp(prefix="scoutsuite_")
        self._extra_args = extra_args or []
        self._timeout_seconds = settings.get("timeout_seconds", 3600)
        self._env = dict(settings.get("env") or {})
        self._regions = [
            r
            for r in (settings.get("regions") or [])
            if r and r.strip() and r.strip().upper() != "ALL"
        ]
        self._init_errors(bool(settings.get("strict", False)))

    def _build_env(self) -> dict[str, str] | None:
        """Process environment: the parent's plus ``env`` (None when unchanged)."""
        if not self._env:
            return None
        import os

        env = os.environ.copy()
        env.update(self._env)
        if "AWS_ACCESS_KEY_ID" in self._env:
            # botocore ignores the key variables while a profile is selected
            env.pop("AWS_PROFILE", None)
            if "AWS_SESSION_TOKEN" not in self._env:
                env.pop("AWS_SESSION_TOKEN", None)
        return env

    def _build_command(self) -> list[str]:
        """Build the ``scout`` argv list."""
        cmd = ["scout", self._provider, "--report-dir", self._report_dir, "--no-browser"]

        if self._profile and self._provider == "aws":
            cmd.extend(["--profile", self._profile])

        if (
            self._provider == "aws"
            and self._regions
            and not any(arg.split("=", 1)[0] == "--regions" for arg in self._extra_args)
        ):
            cmd.extend(["--regions", *self._regions])

        cmd.extend(self._extra_args)
        return cmd

    @staticmethod
    def is_available() -> bool:
        """Check if ScoutSuite CLI is installed."""
        return shutil.which("scout") is not None

    def run(self) -> list[Finding]:
        """Execute ScoutSuite scan and return normalised findings."""
        if not self.is_available():
            self._missing()
            return []

        cmd = self._build_command()

        logger.info("Running ScoutSuite: %s", " ".join(cmd))

        try:
            # The argv list starts with the scanner binary name and shell=False;
            # user-controlled parts are arguments, not code.
            result = subprocess.run(  # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-audit.dangerous-subprocess-use-audit # nosec B603
                cmd,
                capture_output=True,
                text=True,
                timeout=self._timeout_seconds,
                check=False,
                env=self._build_env(),
            )
            if result.returncode != 0:
                logger.warning(
                    "ScoutSuite exited with code %d: %s",
                    result.returncode,
                    result.stderr[:500],
                )
        except subprocess.TimeoutExpired:
            logger.error("ScoutSuite scan timed out after %ds", self._timeout_seconds)
            self._timed_out(self._timeout_seconds)
            return []
        except Exception as exc:
            logger.error("Failed to run ScoutSuite: %s", exc)
            self._fail(ScannerExecutionError("scoutsuite", f"could not run: {exc}"))
            return []

        return self._parse_output()

    @classmethod
    def parse_report(
        cls, path: str, *, strict: bool = False, walk: ReportWalk | None = None
    ) -> list[Finding]:
        """Parse existing ScoutSuite results without running ScoutSuite.

        Accepts the ``scoutsuite_results_*.js`` file itself or a report
        directory that is searched for it with ``walk`` (see
        :class:`~cloudg.scanners.walk.ReportWalk`; symlinks are skipped).
        ScoutSuite's ``--report-dir`` output directory works as-is. With
        ``strict=True`` an unreadable or malformed file raises
        :class:`~cloudg.exceptions.ReportParseError` instead of being skipped.
        """
        files = cls._report_files(path, "scoutsuite_results*.js", strict=strict, walk=walk)
        return cls._report_reader(strict)._parse_files(files)

    def _parse_output(self) -> list[Finding]:
        """Parse ScoutSuite results JS file."""
        report_dir = Path(self._report_dir)
        # ScoutSuite outputs: scoutsuite-results/scoutsuite_results*.js
        results_files = ReportWalk.for_cli().collect(
            report_dir, "scoutsuite_results*.js", scanner=self.scanner_name
        )

        if not results_files:
            logger.warning("No ScoutSuite results found in %s", self._report_dir)
            self._bad_output("produced no results file", path=self._report_dir)
            return []

        return self._parse_files(results_files)

    def _parse_files(self, results_files: list[Path]) -> list[Finding]:
        """Parse a list of ScoutSuite results JS files."""
        findings: list[Finding] = []

        for results_file in results_files:
            try:
                content = results_file.read_text()

                # Strip JS variable assignment: scoutsuite_results = {...}
                # The JSON object starts after the first '='
                payload = _results_json(content)
                if payload is None:
                    logger.warning("Could not extract JSON from %s", results_file)
                    self._bad_output("no JSON object in the results file", path=str(results_file))
                    continue

                data = json.loads(payload)
                findings.extend(self._extract_findings(data, source=str(results_file)))

            except (json.JSONDecodeError, UnicodeDecodeError, OSError) as exc:
                logger.warning("Failed to parse ScoutSuite results: %s", exc)
                self._bad_output(f"could not parse: {exc}", path=str(results_file))

        logger.info("Parsed %d findings from ScoutSuite", len(findings))
        return findings

    def _malformed(self, detail: str, source: str | None) -> None:
        """Skip a part of the results that does not have ScoutSuite's shape.

        The default mode logs a warning and records the problem in
        ``failures``, the way a file with no JSON object is handled; strict
        mode raises it (:class:`~cloudg.exceptions.ReportParseError` from
        ``parse_report``)."""
        logger.warning(
            "Skipping part of ScoutSuite results %s: %s", source or "from the run", detail
        )
        self._bad_output(f"malformed report: {detail}", path=source)

    def _object_field(
        self, data: Any, field: str, owner: str, source: str | None
    ) -> dict[str, Any]:
        """``data[field]`` (default ``{}``) when it is an object, else ``{}``.

        ``services`` and a service's ``findings`` are walked with
        ``.items()``, which only an object has, so any other value is
        reported through :meth:`_malformed`."""
        value = data.get(field, {})
        if isinstance(value, dict):
            return value
        self._malformed(f"'{field}' of {owner} is not an object", source)
        return {}

    def _extract_findings(
        self, data: dict[str, Any], *, source: str | None = None
    ) -> list[Finding]:
        """Extract findings from parsed ScoutSuite JSON data."""
        findings: list[Finding] = []
        if not isinstance(data, dict):
            self._malformed("the results are not an object", source)
            return findings

        # ScoutSuite organises findings by service
        services = self._object_field(data, "services", "the results", source)

        for service_name, service_data in services.items():
            if not isinstance(service_data, dict):
                continue

            findings_data = self._object_field(service_data, "findings", "a service", source)
            for finding_key, finding_data in findings_data.items():
                if not isinstance(finding_data, dict):
                    continue
                findings.extend(
                    self._finding_items(service_name, finding_key, finding_data, source)
                )

        return findings

    def _finding_items(
        self,
        service_name: str,
        finding_key: str,
        finding_data: dict[str, Any],
        source: str | None,
    ) -> list[Finding]:
        """One cloudg finding per flagged item of a ScoutSuite finding.

        A finding with no flagged items gives none, whatever else it holds,
        as it always did. One whose fields cannot be read (see
        :func:`_finding_problem`) is reported through :meth:`_malformed`
        and gives none."""
        if finding_data.get("flagged_items", 0) == 0:
            return []
        problem = _finding_problem(finding_data)
        if problem:
            self._malformed(problem, source)
            return []

        severity_str = finding_data.get("level", "warning").lower()
        severity = _SEVERITY_MAP.get(severity_str, Severity.MEDIUM)

        frameworks = _compliance_frameworks(finding_data)
        return [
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
            for item in finding_data.get("items", [])
        ]


def _finding_problem(finding_data: dict[str, Any]) -> str | None:
    """Why a flagged ScoutSuite finding cannot be read, or None when it can.

    These are the values that used to raise: a ``level`` with no
    ``.lower()``, a truthy ``compliance`` or an ``items`` that a loop
    cannot walk, and, once there is an item to turn into a finding, a
    ``rationale`` or ``remediation`` that the Finding model rejects. A
    string or object ``items`` is still walked character by character or
    key by key, as before.
    """
    if not is_text(finding_data.get("level", "warning")):
        return "'level' of a finding is not a string"
    if not walkable(finding_data.get("compliance") or []):
        return "'compliance' of a finding is not a list"
    items = finding_data.get("items", [])
    if not walkable(items):
        return "'items' of a finding is not a list"
    if not items:
        return None
    if not is_text(finding_data.get("rationale", "")):
        return "'rationale' of a finding is not a string"
    remediation = finding_data.get("remediation", "")
    if remediation is not None and not is_text(remediation):
        return "'remediation' of a finding is not a string"
    return None
