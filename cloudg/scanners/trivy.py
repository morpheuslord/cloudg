"""Trivy container and CVE scanner wrapper."""

from __future__ import annotations

import json
import logging
import shutil
import subprocess  # nosec B404 - runs the wrapped scanner CLIs with argv lists, never a shell
from typing import Any

from cloudg.exceptions import ReportParseError, ScannerExecutionError
from cloudg.scanners._errors import ScannerErrorLog
from cloudg.scanners._shape import object_entries, walkable
from cloudg.scanners.walk import ReportWalk
from cloudg.schema.models import Finding, Severity

logger = logging.getLogger(__name__)

_SEVERITY_MAP = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
    "UNKNOWN": Severity.INFO,
}


class TrivyScanner(ScannerErrorLog):
    """Wraps Trivy CLI for container image CVE and secret scanning.

    Scans container images from ECR/ACR/GCR and maps CVEs to findings.
    With ``strict=True`` a failure raises a :mod:`cloudg.exceptions`
    ``ScannerError`` instead of being recorded in ``errors``.
    """

    scanner_name = "trivy"
    executable = "trivy"
    install_hint = "see https://trivy.dev/"

    def __init__(
        self,
        extra_args: list[str] | None = None,
        timeout_seconds: int = 1800,
        strict: bool = False,
    ) -> None:
        """``timeout_seconds`` applies to each image or directory scan."""
        self._extra_args = extra_args or []
        self._timeout_seconds = timeout_seconds
        self._init_errors(strict)

    @staticmethod
    def is_available() -> bool:
        """Check if Trivy is installed."""
        return shutil.which("trivy") is not None

    def scan_image(self, image: str) -> list[Finding]:
        """Scan a single container image for CVEs.

        Args:
            image: Full image reference (e.g. 123456.dkr.ecr.us-east-1.amazonaws.com/app:latest).

        Returns:
            List of Finding objects for discovered CVEs.
        """
        if not self.is_available():
            self._missing()
            return []

        cmd = [
            "trivy",
            "image",
            "--format",
            "json",
            "--quiet",
            *self._extra_args,
            image,
        ]

        logger.info("Running Trivy: %s", " ".join(cmd))

        try:
            # The argv list starts with the scanner binary name and shell=False;
            # user-controlled parts are arguments, not code.
            result = subprocess.run(  # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-audit.dangerous-subprocess-use-audit # nosec B603
                cmd,
                capture_output=True,
                text=True,
                timeout=self._timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired:
            logger.error(
                "Trivy scan timed out after %ds for image %s", self._timeout_seconds, image
            )
            self._timed_out(self._timeout_seconds, image)
            return []
        except Exception as exc:
            logger.error("Failed to run Trivy for %s: %s", image, exc)
            self._fail(
                ScannerExecutionError("trivy", f"could not scan {image}: {exc}", target=image)
            )
            return []

        return self._parse_output(result.stdout, image)

    def scan_images(self, images: list[str]) -> list[Finding]:
        """Scan multiple container images.

        Args:
            images: List of image references.

        Returns:
            Combined list of Finding objects.
        """
        all_findings: list[Finding] = []
        for image in images:
            all_findings.extend(self.scan_image(image))
        return all_findings

    def scan_filesystem(self, directories: list[str]) -> list[Finding]:
        """Scan filesystem directories for misconfigurations and vulnerabilities.

        Uses 'trivy fs' to scan IaC files, lock files, and other artifacts
        without requiring container images.

        Args:
            directories: List of directory paths to scan.

        Returns:
            Combined list of Finding objects.
        """
        if not self.is_available():
            self._missing()
            return []

        all_findings: list[Finding] = []
        for directory in directories:
            cmd = [
                "trivy",
                "fs",
                "--format",
                "json",
                "--quiet",
                "--scanners",
                "vuln,misconfig,secret",
                *self._extra_args,
                directory,
            ]

            logger.info("Running Trivy filesystem scan: %s", " ".join(cmd))

            try:
                # The argv list starts with the scanner binary name and shell=False;
                # user-controlled parts are arguments, not code.
                result = subprocess.run(  # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-audit.dangerous-subprocess-use-audit # nosec B603
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=self._timeout_seconds,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                logger.error(
                    "Trivy filesystem scan timed out after %ds for %s",
                    self._timeout_seconds,
                    directory,
                )
                self._timed_out(self._timeout_seconds, directory)
                continue
            except Exception as exc:
                logger.error("Failed to run Trivy fs for %s: %s", directory, exc)
                self._fail(
                    ScannerExecutionError(
                        "trivy", f"could not scan {directory}: {exc}", target=directory
                    )
                )
                continue

            findings = self._parse_fs_output(result.stdout, directory)
            all_findings.extend(findings)

        return all_findings

    @classmethod
    def parse_report(
        cls, path: str, *, strict: bool = False, walk: ReportWalk | None = None
    ) -> list[Finding]:
        """Parse existing Trivy JSON output without running Trivy.

        Accepts a ``trivy image|fs --format json`` report file or a
        directory of them, searched with ``walk`` (see
        :class:`~cloudg.scanners.walk.ReportWalk`; symlinks are skipped).
        Image scans and filesystem/repository scans are told apart by the
        report's ``ArtifactType`` field. With ``strict=True`` an unreadable
        or malformed file raises :class:`~cloudg.exceptions.ReportParseError`
        instead of being skipped.
        """
        candidates = cls._report_files(path, "*.json", strict=strict, walk=walk)
        scanner = cls._report_reader(strict)
        findings: list[Finding] = []
        for file_path in candidates:
            try:
                content = file_path.read_text()
                data = json.loads(content)
            except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                if strict:
                    raise ReportParseError(
                        "trivy", f"could not read: {exc}", path=str(file_path)
                    ) from exc
                logger.warning("Failed to read Trivy output %s: %s", file_path, exc)
                continue
            if not isinstance(data, dict):
                if strict:
                    raise ReportParseError("trivy", "not a Trivy JSON report", path=str(file_path))
                logger.warning("Unrecognised Trivy output structure in %s", file_path)
                continue

            artifact = data.get("ArtifactName", str(file_path))
            source = str(file_path)
            if data.get("ArtifactType") == "container_image":
                findings.extend(scanner._parse_output(content, artifact, source=source))
            else:
                # filesystem / repository scans: the fs parser also handles
                # misconfigurations and secrets, so it covers everything else
                findings.extend(scanner._parse_fs_output(content, artifact, source=source))
        return findings

    def _malformed(self, detail: str, artifact: Any, source: str | None) -> None:
        """Skip a part of the report that does not have Trivy's shape.

        The default mode logs a warning and records the problem in
        ``failures``, the way output that is not JSON is handled; strict
        mode raises it (:class:`~cloudg.exceptions.ReportParseError` from
        ``parse_report``)."""
        logger.warning("Skipping part of Trivy output for %s: %s", artifact, detail)
        self._bad_output(f"malformed report for {artifact}: {detail}", path=source)

    def _results(self, data: Any, artifact: Any, source: str | None) -> list[dict[str, Any]]:
        """The entries of the report's ``Results`` that are objects.

        A report that is not an object, or whose ``Results`` is not a list,
        gives none; an entry that is not an object is left out. Each one is
        reported through :meth:`_malformed`."""
        if not isinstance(data, dict):
            self._malformed("not a Trivy JSON report", artifact, source)
            return []
        entries = object_entries(data.get("Results", []))
        if entries is None:
            self._malformed("'Results' is not a list", artifact, source)
            return []
        results: list[dict[str, Any]] = []
        for result in entries:
            if isinstance(result, dict):
                results.append(result)
            else:
                self._malformed("an entry of 'Results' is not an object", artifact, source)
        return results

    def _result_items(
        self, result: dict[str, Any], key: str, artifact: Any, source: str | None
    ) -> Any:
        """``result[key]`` (Vulnerabilities, Misconfigurations, Secrets) to walk.

        An item that is not an object is already skipped by its own
        parser, so only a value that cannot be walked at all (a number,
        ``null``) is reported through :meth:`_malformed` and read as empty."""
        items = result.get(key, [])
        if walkable(items):
            return items
        self._malformed(f"'{key}' of a result is not a list", artifact, source)
        return []

    def _parse_fs_output(
        self, stdout: str, directory: str, *, source: str | None = None
    ) -> list[Finding]:
        """Parse Trivy filesystem scan JSON output."""
        findings: list[Finding] = []

        if not stdout.strip():
            logger.warning("Trivy fs produced no output for %s", directory)
            return []

        try:
            data = json.loads(stdout)
        except json.JSONDecodeError as exc:
            logger.warning("Failed to parse Trivy fs JSON: %s", exc)
            self._bad_output(f"fs output for {directory} is not JSON: {exc}")
            return []

        for result in self._results(data, directory, source):
            target = result.get("Target", "")
            target_type = result.get("Type", "")

            # Vulnerabilities (from lock files, package manifests)
            for vuln in self._result_items(result, "Vulnerabilities", directory, source):
                finding = self._parse_vulnerability(vuln, directory, target, target_type)
                if finding:
                    findings.append(finding)

            # Misconfigurations (from IaC files)
            for misconfig in self._result_items(result, "Misconfigurations", directory, source):
                finding = self._parse_misconfig(misconfig, directory, target)
                if finding:
                    findings.append(finding)

            # Secret findings
            for secret in self._result_items(result, "Secrets", directory, source):
                finding = self._parse_secret(secret, directory, target)
                if finding:
                    findings.append(finding)

        logger.info("Parsed %d findings from Trivy fs for %s", len(findings), directory)
        return findings

    def _parse_misconfig(
        self,
        misconfig: dict[str, Any],
        directory: str,
        target: str,
    ) -> Finding | None:
        """Parse a single Trivy misconfiguration finding."""
        try:
            severity_str = misconfig.get("Severity", "UNKNOWN").upper()
            severity = _SEVERITY_MAP.get(severity_str, Severity.MEDIUM)

            misconfig_id = misconfig.get("ID", "")
            title = misconfig.get("Title", "")
            description = misconfig.get("Description", "")
            if len(description) > 500:
                description = description[:500] + "..."

            resolution = misconfig.get("Resolution", "")
            primary_url = misconfig.get("PrimaryURL", "")

            return Finding(
                resource_id=directory,
                resource_arn=directory,
                severity=severity,
                title=f"[Trivy/IaC] {misconfig_id}: {title}",
                description=description,
                evidence=f"Directory: {directory}, Target: {target}",
                remediation=resolution
                if resolution
                else primary_url or f"See Trivy check {misconfig_id}",
                source_tool="trivy",
                source_finding_id=misconfig_id,
                compliance_frameworks=["CIS"],
            )
        except Exception as exc:
            logger.debug("Failed to parse Trivy misconfiguration: %s", exc)
            return None

    def _parse_output(self, stdout: str, image: str, *, source: str | None = None) -> list[Finding]:
        """Parse Trivy JSON output."""
        findings: list[Finding] = []

        if not stdout.strip():
            return []

        try:
            data = json.loads(stdout)
        except json.JSONDecodeError as exc:
            logger.warning("Failed to parse Trivy JSON: %s", exc)
            self._bad_output(f"output for {image} is not JSON: {exc}")
            return []

        for result in self._results(data, image, source):
            target = result.get("Target", "")
            target_type = result.get("Type", "")

            # CVE vulnerabilities
            for vuln in self._result_items(result, "Vulnerabilities", image, source):
                finding = self._parse_vulnerability(vuln, image, target, target_type)
                if finding:
                    findings.append(finding)

            # Secret findings
            for secret in self._result_items(result, "Secrets", image, source):
                finding = self._parse_secret(secret, image, target)
                if finding:
                    findings.append(finding)

        logger.info("Parsed %d findings from Trivy for %s", len(findings), image)
        return findings

    def _parse_vulnerability(
        self,
        vuln: dict[str, Any],
        image: str,
        target: str,
        target_type: str,
    ) -> Finding | None:
        """Parse a single Trivy CVE vulnerability."""
        try:
            severity_str = vuln.get("Severity", "UNKNOWN").upper()
            severity = _SEVERITY_MAP.get(severity_str, Severity.MEDIUM)

            cve_id = vuln.get("VulnerabilityID", "")
            pkg_name = vuln.get("PkgName", "")
            installed_version = vuln.get("InstalledVersion", "")
            fixed_version = vuln.get("FixedVersion", "")

            description = vuln.get("Description", "")
            if len(description) > 500:
                description = description[:500] + "..."

            cvss_score = None
            cvss_data = vuln.get("CVSS", {})
            for source in cvss_data.values():
                if isinstance(source, dict) and "V3Score" in source:
                    cvss_score = source["V3Score"]
                    break

            remediation = ""
            if fixed_version:
                remediation = f"Update {pkg_name} from {installed_version} to {fixed_version}"
            else:
                remediation = (
                    f"No fix available for {cve_id} in {pkg_name}. Consider alternative packages."
                )

            return Finding(
                resource_id=image,
                resource_arn=image,
                severity=severity,
                title=f"[Trivy] {cve_id}: {pkg_name} ({target_type})",
                description=description,
                evidence=f"Image: {image}, Target: {target}, Package: {pkg_name}@{installed_version}",
                remediation=remediation,
                source_tool="trivy",
                source_finding_id=cve_id,
                cvss_score=cvss_score,
                compliance_frameworks=["CVE"],
            )
        except Exception as exc:
            logger.debug("Failed to parse Trivy vulnerability: %s", exc)
            return None

    def _parse_secret(
        self,
        secret: dict[str, Any],
        image: str,
        target: str,
    ) -> Finding | None:
        """Parse a Trivy secret finding."""
        try:
            return Finding(
                resource_id=image,
                resource_arn=image,
                severity=Severity.HIGH,
                title=f"[Trivy] Secret found in container image: {secret.get('RuleID', 'unknown')}",
                description=f"Category: {secret.get('Category', '')}, Title: {secret.get('Title', '')}",
                evidence=f"Image: {image}, Target: {target}, Match: {secret.get('Match', '')[:200]}",
                remediation="Remove secrets from container images. Use secret management services (AWS Secrets Manager, Azure Key Vault, GCP Secret Manager).",
                source_tool="trivy",
                source_finding_id=secret.get("RuleID", ""),
            )
        except Exception as exc:
            logger.debug("Failed to parse a Trivy sensitive-data result: %s", exc)
            return None
