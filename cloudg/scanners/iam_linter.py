"""IAM policy linter using Parliament and policy-sentry."""

from __future__ import annotations

import importlib
import importlib.resources
import json
import logging
import sys
from types import ModuleType

from cloudg.exceptions import ScannerExecutionError
from cloudg.scanners._errors import ScannerErrorLog
from cloudg.schema.models import CloudAsset, AssetType, Finding, Severity

logger = logging.getLogger(__name__)


class IAMLinter(ScannerErrorLog):
    """Analyses IAM policies using Parliament for linting and policy-sentry for least-privilege scoring.

    Parliament: Detects wildcard abuse, logical errors, unused conditions.
    Policy-sentry: Scores how over-permissioned policies are.

    A policy Parliament cannot analyse is recorded in ``failures`` (or
    raised, with ``strict=True``); the wildcard checks still run on it.
    """

    scanner_name = "parliament"

    def __init__(self, strict: bool = False) -> None:
        self._init_errors(strict)
        self._parliament_available = False
        self._policy_sentry_available = False
        self._check_availability()

    def _check_availability(self) -> None:
        """Check which IAM analysis tools are available."""
        try:
            self._import_parliament()
            self._parliament_available = True
        except ImportError:
            logger.warning("parliament not installed. Install with: pip install parliament")

        try:
            import policy_sentry  # noqa: F401

            self._policy_sentry_available = True
        except ImportError:
            logger.debug("policy-sentry not installed. Install with: pip install policy-sentry")

    @classmethod
    def _import_parliament(cls) -> ModuleType:
        """Import parliament, even on a machine without setuptools.

        parliament 1.6.4 still does ``import pkg_resources`` when it loads,
        only to find its two bundled data files. setuptools 82 removed
        ``pkg_resources`` and the releases that still ship it carry CVEs, so
        cloudg does not install setuptools at all. When that import is the
        only thing missing, we lend parliament a tiny ``pkg_resources`` with
        just ``resource_filename`` for the length of the import, then put
        ``sys.modules`` back exactly as it was so no other library ever sees
        the stand-in. A real ``pkg_resources`` is always used as is, and any
        other import failure is raised to the caller unchanged.
        """
        try:
            return importlib.import_module("parliament")
        except ModuleNotFoundError as exc:
            if exc.name != "pkg_resources":
                raise

        missing = object()
        previous = sys.modules.get("pkg_resources", missing)
        stand_in = ModuleType("pkg_resources")
        stand_in.resource_filename = cls._resource_filename  # type: ignore[attr-defined]
        sys.modules["pkg_resources"] = stand_in
        try:
            return importlib.import_module("parliament")
        finally:
            if previous is missing:
                sys.modules.pop("pkg_resources", None)
            else:
                sys.modules["pkg_resources"] = previous

    @staticmethod
    def _resource_filename(package: str, name: str) -> str:
        """Return the path of a data file shipped inside ``package``.

        This is the one ``pkg_resources`` call parliament makes, done with the
        standard library instead.
        """
        return str(importlib.resources.files(package) / name)

    def analyze_policies(self, assets: list[CloudAsset]) -> list[Finding]:
        """Analyse all IAM policy assets.

        Args:
            assets: List of cloud assets (filters for IAM_POLICY and IAM_ROLE types).

        Returns:
            List of Finding objects for IAM policy issues.
        """
        findings: list[Finding] = []

        iam_assets = [
            a for a in assets if a.asset_type in (AssetType.IAM_POLICY, AssetType.IAM_ROLE)
        ]

        for asset in iam_assets:
            policy_doc = asset.metadata.get("assume_role_policy") or asset.metadata.get(
                "policy_document"
            )
            if not policy_doc:
                continue

            # Ensure it's a JSON string. Lists and numbers are dumped as JSON too,
            # so the wildcard check sees them for what they are.
            if isinstance(policy_doc, str):
                policy_str = policy_doc
            else:
                policy_str = json.dumps(policy_doc, default=str)

            # Run Parliament linting
            if self._parliament_available:
                findings.extend(self._lint_with_parliament(policy_str, asset))

            # Check for wildcard permissions
            findings.extend(self._check_wildcards(policy_str, asset))

        logger.info("IAM linter produced %d findings", len(findings))
        return findings

    def _lint_with_parliament(self, policy_str: str, asset: CloudAsset) -> list[Finding]:
        """Run Parliament linter on a policy document."""
        findings: list[Finding] = []

        try:
            parliament = self._import_parliament()
            analyzed = parliament.analyze_policy_string(policy_str)

            for finding in analyzed.findings:
                severity = self._map_parliament_severity(finding.severity)
                # parliament gives some details as lists or dicts (RESOURCE_STAR
                # lists every action), but Finding.description must be text.
                detail = getattr(finding, "detail", None) or str(finding)
                if not isinstance(detail, str):
                    detail = json.dumps(detail, default=str)
                findings.append(
                    Finding(
                        resource_id=asset.id,
                        resource_arn=asset.arn,
                        severity=severity,
                        title=f"[Parliament] IAM policy issue: {finding.issue}",
                        description=detail,
                        evidence=f"Policy: {asset.name}, Issue: {finding.issue}",
                        remediation=(
                            "Review and fix the IAM policy. Follow least-privilege "
                            "principles. Use policy-sentry to generate scoped policies."
                        ),
                        source_tool="parliament",
                        compliance_frameworks=["CIS", "NIST-800-53"],
                    )
                )
        except Exception as exc:
            logger.debug("Parliament analysis failed for %s: %s", asset.name, exc)
            self._fail(
                ScannerExecutionError(
                    "parliament", f"could not analyse {asset.name}: {exc}", target=asset.name
                ),
                stops_run=False,
            )

        return findings

    def _check_wildcards(self, policy_str: str, asset: CloudAsset) -> list[Finding]:
        """Check for wildcard permissions (Action: * or Resource: *).

        A policy that is valid JSON but not an object is recorded in
        ``failures`` (raised with ``strict=True``), like a parliament failure.
        A single statement dict counts as a one-item list, as AWS allows, and
        anything in Statement that is not a dict is skipped, so one odd
        policy never stops the rest of the scan.
        """
        findings: list[Finding] = []

        try:
            policy = json.loads(policy_str)
        except json.JSONDecodeError:
            return findings

        if not isinstance(policy, dict):
            self._fail(
                ScannerExecutionError(
                    self.scanner_name,
                    f"policy {asset.name} is a JSON {type(policy).__name__}, not an object",
                    target=asset.name,
                ),
                stops_run=False,
            )
            return findings

        statements = policy.get("Statement", [])
        if isinstance(statements, dict):
            statements = [statements]
        if not isinstance(statements, list):
            return findings

        for statement in statements:
            if isinstance(statement, dict):
                findings.extend(self._check_statement_wildcards(statement, asset))

        return findings

    def _check_statement_wildcards(self, statement: dict, asset: CloudAsset) -> list[Finding]:
        """Check a single policy statement for wildcard permissions."""
        findings: list[Finding] = []
        if statement.get("Effect") != "Allow":
            return findings

        actions = statement.get("Action", [])
        resources = statement.get("Resource", [])

        # Action and Resource may be one string or a list; anything else
        # (a number, null, an object) holds no wildcard we can read.
        actions = [actions] if isinstance(actions, str) else actions
        resources = [resources] if isinstance(resources, str) else resources
        if not isinstance(actions, list):
            actions = []
        if not isinstance(resources, list):
            resources = []

        # Check for wildcard actions
        if "*" in actions:
            findings.append(self._wildcard_action_finding(statement, asset))

        # Check for wildcard resources with sensitive actions
        if "*" in resources:
            if self._has_sensitive_actions(actions) or "*" in actions:
                findings.append(self._wildcard_resource_finding(statement, asset))

        return findings

    @staticmethod
    def _has_sensitive_actions(actions: list) -> bool:
        """Check whether any non-wildcard action targets a sensitive service."""
        sensitive_prefixes = ("iam:", "sts:", "kms:", "s3:", "ec2:", "lambda:")
        return any(
            any(a.startswith(p) for p in sensitive_prefixes)
            for a in actions
            if isinstance(a, str) and a != "*"
        )

    @staticmethod
    def _wildcard_action_finding(statement: dict, asset: CloudAsset) -> Finding:
        """Build the finding for an 'Action: *' statement."""
        return Finding(
            resource_id=asset.id,
            resource_arn=asset.arn,
            severity=Severity.HIGH,
            title=f"Wildcard Action (*) in IAM policy: {asset.name}",
            description=(
                f"The IAM policy '{asset.name}' grants 'Action: *' "
                f"(all actions). This violates least-privilege principles."
            ),
            evidence=f"Statement: {json.dumps(statement)[:500]}",
            remediation=(
                "Replace 'Action: *' with specific actions required "
                "by the workload. Use AWS Access Advisor to identify "
                "unused permissions."
            ),
            source_tool="cloudg-iam",
            compliance_frameworks=["CIS", "NIST-800-53", "SOC2"],
        )

    @staticmethod
    def _wildcard_resource_finding(statement: dict, asset: CloudAsset) -> Finding:
        """Build the finding for a 'Resource: *' statement with sensitive actions."""
        return Finding(
            resource_id=asset.id,
            resource_arn=asset.arn,
            severity=Severity.HIGH,
            title=f"Wildcard Resource (*) in IAM policy: {asset.name}",
            description=(
                f"The IAM policy '{asset.name}' grants access to "
                f"'Resource: *' (all resources) for sensitive actions."
            ),
            evidence=f"Statement: {json.dumps(statement)[:500]}",
            remediation=(
                "Scope 'Resource' to specific ARN patterns. "
                "Use conditions to further restrict access."
            ),
            source_tool="cloudg-iam",
            compliance_frameworks=["CIS", "NIST-800-53"],
        )

    @staticmethod
    def _map_parliament_severity(severity: str) -> Severity:
        """Map Parliament severity to our Severity enum."""
        mapping = {
            "CRITICAL": Severity.CRITICAL,
            "HIGH": Severity.HIGH,
            "MEDIUM": Severity.MEDIUM,
            "LOW": Severity.LOW,
            "INFO": Severity.INFO,
            "WARNING": Severity.MEDIUM,
        }
        return mapping.get(str(severity).upper(), Severity.MEDIUM)
