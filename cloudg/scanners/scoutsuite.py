"""ScoutSuite multi-cloud audit scanner wrapper."""

from __future__ import annotations

import json
import logging
import re
import shutil
import subprocess  # nosec B404 - runs the wrapped scanner CLIs with argv lists, never a shell
import tempfile
from pathlib import Path
from typing import Any, TypedDict, Unpack

from cloudg.exceptions import ScannerExecutionError
from cloudg.scanners._errors import ScannerErrorLog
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
                match = re.search(r"=\s*({.*})\s*;?\s*$", content, re.DOTALL)
                if not match:
                    logger.warning("Could not extract JSON from %s", results_file)
                    self._bad_output("no JSON object in the results file", path=str(results_file))
                    continue

                data = json.loads(match.group(1))
                findings.extend(self._extract_findings(data))

            except (json.JSONDecodeError, UnicodeDecodeError, OSError) as exc:
                logger.warning("Failed to parse ScoutSuite results: %s", exc)
                self._bad_output(f"could not parse: {exc}", path=str(results_file))

        logger.info("Parsed %d findings from ScoutSuite", len(findings))
        return findings

    def _extract_findings(self, data: dict[str, Any]) -> list[Finding]:
        """Extract findings from parsed ScoutSuite JSON data."""
        findings: list[Finding] = []

        # ScoutSuite organises findings by service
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
                severity = _SEVERITY_MAP.get(severity_str, Severity.MEDIUM)

                frameworks = _compliance_frameworks(finding_data)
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
