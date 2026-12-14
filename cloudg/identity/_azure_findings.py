"""The one-hop ``CLOUDG-IAM-3xx`` rules over an Azure identity graph.

Private helper of :mod:`cloudg.identity.azure`; call
:func:`cloudg.identity.azure.findings`. Each rule reads only the graph the
deriver built, so it can be tested on a hand-made graph. Rule sources:
https://bloodhound.specterops.io/get-started/security-boundaries/tier-zero-members.md ,
https://dirkjanm.io/azure-ad-privilege-escalation-application-admin/ ,
https://dirkjanm.io/persisting-with-federated-credentials-entra-apps-managed-identities/ ,
https://securitylabs.datadoghq.com/articles/escalating-privileges-to-read-secrets-with-azure-key-vault-access-policies.md .
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any, Iterator

from cloudg.identity._azure_inventory import _AZ
from cloudg.identity.model import IdentityEdgeKind, IdentityGraph, analysis_finding
from cloudg.schema.models import AssetType, Finding, Severity

_K = IdentityEdgeKind

RULES: dict[str, str] = {
    "CLOUDG-IAM-301": "Privileged service principal has owners",
    "CLOUDG-IAM-302": "Non-admin can add credentials to a privileged service principal",
    "CLOUDG-IAM-303": "External application holds privileged Entra or Graph permissions",
    "CLOUDG-IAM-304": "Privileged identity trusts a broad federated credential",
    "CLOUDG-IAM-305": "Admin managed identity on a workload a non-admin can control",
    "CLOUDG-IAM-306": "Access-policy Key Vault writable by non-admins",
    "CLOUDG-IAM-307": "PIM-eligible tier-zero role holders",
}


def _attr(graph: IdentityGraph, node: str, key: str) -> Any:
    return graph.graph.nodes[node].get(key) if node in graph.graph else None


def _label(graph: IdentityGraph, node: str) -> str:
    return str(_attr(graph, node, "name") or node)


def _key(graph: IdentityGraph, node: str) -> str:
    return str(_attr(graph, node, "arn") or node)


def _admin(graph: IdentityGraph, node: str) -> bool:
    return bool(_attr(graph, node, "privileged")) or node in graph.tier_zero


def _azure_edges(graph: IdentityGraph, kind: IdentityEdgeKind) -> Iterator[tuple[str, str, dict]]:
    for u, v, data in graph.edges(kind):
        if data.get("provider") == _AZ.value:
            yield u, v, data


def _app_sps(graph: IdentityGraph) -> dict[str, list[str]]:
    out: dict[str, list[str]] = defaultdict(list)
    for u, v, _ in _azure_edges(graph, _K.RUNS_AS):
        if _attr(graph, u, "asset_type") == AssetType.APP_REGISTRATION.value:
            out[u].append(v)
    return out


def _behind(graph: IdentityGraph, apps: dict[str, list[str]], node: str) -> list[str]:
    return sorted(apps[node]) if node in apps else [node]


def _severity(graph: IdentityGraph, node: str, default: Severity) -> Severity:
    return Severity.CRITICAL if node in graph.tier_zero else default


def _finding(graph: IdentityGraph, rule: str, node: str, key: str, **kw: Any) -> Finding:
    return analysis_finding(
        rule=rule,
        key=key,
        resource_id=node,
        resource_arn=_attr(graph, node, "arn"),
        title=kw.pop("title", RULES[rule]),
        **kw,
    )


def _owned_privileged_sps(graph: IdentityGraph) -> list[Finding]:
    """CLOUDG-IAM-301: a privileged service principal (or its app) has owners."""
    apps = _app_sps(graph)
    owners: dict[str, set[str]] = defaultdict(set)
    for u, v, data in _azure_edges(graph, _K.CAN_ADD_CREDENTIAL):
        if data.get("primitive_id") != "A6":
            continue
        for sp in _behind(graph, apps, v):
            if _admin(graph, sp):
                owners[sp].add(u)
    out = []
    for sp, who in sorted(owners.items()):
        names = ", ".join(sorted(_label(graph, o) for o in who))
        out.append(
            _finding(
                graph,
                "CLOUDG-IAM-301",
                sp,
                _key(graph, sp),
                severity=_severity(graph, sp, Severity.HIGH),
                description=f"{_label(graph, sp)} is privileged "
                f"({'; '.join(_attr(graph, sp, 'privileged_reasons') or [])}) and has owners "
                f"who can add credentials to it or its application: {names}.",
                evidence=f"owners: {names}",
                remediation="Remove owners from privileged applications and service principals; "
                "manage their credentials through a tier-zero process.",
            )
        )
    return out


def _credential_adders(graph: IdentityGraph) -> list[Finding]:
    """CLOUDG-IAM-302: a non-admin can add credentials to a privileged identity."""
    apps = _app_sps(graph)
    pairs: dict[tuple[str, str], set[str]] = defaultdict(set)
    for u, v, data in _azure_edges(graph, _K.CAN_ADD_CREDENTIAL):
        if _admin(graph, u):
            continue
        for target in _behind(graph, apps, v):
            if target != u and _admin(graph, target):
                pairs[(u, target)].add(str(data.get("primitive_id")))
    out = []
    for (source, target), primitives in sorted(pairs.items()):
        out.append(
            _finding(
                graph,
                "CLOUDG-IAM-302",
                target,
                f"{_key(graph, source)}|{_key(graph, target)}",
                severity=_severity(graph, target, Severity.HIGH),
                description=f"{_label(graph, source)} holds no admin role but can add a secret, "
                f"certificate or federated credential to {_label(graph, target)}, which is "
                "privileged, and then sign in as it.",
                evidence=f"from: {_key(graph, source)}; primitives: {', '.join(sorted(primitives))}",
                remediation="Remove the ownership or scoped application role, or move the "
                "permissions off the privileged identity.",
            )
        )
    return out


def _external_apps(graph: IdentityGraph) -> list[Finding]:
    """CLOUDG-IAM-303: an app from another tenant holds privileged roles here."""
    out = []
    for node, data in sorted(graph.graph.nodes(data=True)):
        reasons = data.get("privileged_entra")
        if not (data.get("external_application") and reasons) or data.get("microsoft_first_party"):
            continue
        out.append(
            _finding(
                graph,
                "CLOUDG-IAM-303",
                node,
                _key(graph, node),
                severity=_severity(graph, node, Severity.HIGH),
                description=f"{_label(graph, node)} belongs to an application registered in "
                f"another tenant and holds: {'; '.join(reasons)}. Whoever controls that "
                "application's credentials in its home tenant holds these permissions here.",
                evidence="; ".join(reasons),
                remediation="Review the consent; grant the vendor application only the "
                "permissions it needs, or remove it.",
            )
        )
    return out


def _broad_federation(graph: IdentityGraph) -> list[Finding]:
    """CLOUDG-IAM-304: federated credential with a broad subject on a privileged identity."""
    apps = _app_sps(graph)
    out = []
    for fed, target, _ in sorted(_azure_edges(graph, _K.CAN_FEDERATE)):
        if not _attr(graph, fed, "broad_subject"):
            continue  # pinned to one subject: the issuer alone admits no one else
        if not any(_admin(graph, n) for n in _behind(graph, apps, target) + [target]):
            continue
        issuer, subject = _attr(graph, fed, "issuer"), _attr(graph, fed, "subject")
        shared = bool(_attr(graph, fed, "shared_issuer"))
        why = "any repository or tenant on that shared issuer" if shared else "many workloads"
        out.append(
            _finding(
                graph,
                "CLOUDG-IAM-304",
                target,
                f"{_key(graph, target)}|{issuer}|{subject}",
                severity=Severity.HIGH if shared else Severity.MEDIUM,
                description=f"{_label(graph, target)} is privileged and trusts tokens from "
                f"{issuer} for subject '{subject}', which admits {why}.",
                evidence=f"issuer: {issuer}; subject: {subject}",
                remediation="Pin the federated credential to one repository, branch or "
                "environment, or move privileged roles to a dedicated identity.",
            )
        )
    return out


def _controllable_identities(graph: IdentityGraph) -> list[Finding]:
    """CLOUDG-IAM-305: admin managed identity on a workload a non-admin can control."""
    controllers: dict[str, set[str]] = defaultdict(set)
    for u, v, _ in _azure_edges(graph, _K.CAN_CONTROL_WORKLOAD):
        if not _admin(graph, u):
            controllers[v].add(u)
    runs_as: dict[str, list[str]] = defaultdict(list)
    for u, v, _ in _azure_edges(graph, _K.RUNS_AS):
        runs_as[u].append(v)
    out = []
    for workload, who in sorted(controllers.items()):
        ids = _admin_identities(graph, workload, runs_as)
        if not ids:
            continue
        top = Severity.CRITICAL if any(i in graph.tier_zero for i in ids) else Severity.HIGH
        names = ", ".join(sorted(_label(graph, c) for c in who))
        out.append(
            _finding(
                graph,
                "CLOUDG-IAM-305",
                workload,
                _key(graph, workload),
                severity=top,
                description=f"{_label(graph, workload)} runs with privileged managed identity "
                f"{', '.join(_label(graph, i) for i in ids)}; {names} can run code on it "
                "without holding an admin role and take the identity's token.",
                evidence=f"controllers: {names}",
                remediation="Give the workload a least-privilege identity, or restrict who "
                "can run commands on or deploy to it.",
            )
        )
    return out


def _admin_identities(
    graph: IdentityGraph, workload: str, runs_as: dict[str, list[str]]
) -> list[str]:
    """The privileged identities a workload runs as: its own (system-assigned) first."""
    own = [workload] if _admin(graph, workload) else []
    return own + sorted(i for i in runs_as.get(workload, []) if _admin(graph, i))


def _key_vault_writers(graph: IdentityGraph) -> list[Finding]:
    """CLOUDG-IAM-306: access-policy Key Vault where non-admins hold vaults/write."""
    writers: dict[str, set[str]] = defaultdict(set)
    for u, v, data in _azure_edges(graph, _K.CAN_READ_SECRETS):
        if data.get("primitive_id") == "A29" and not _admin(graph, u):
            writers[v].add(u)
    out = []
    for vault, who in sorted(writers.items()):
        names = ", ".join(sorted(_label(graph, w) for w in who))
        out.append(
            _finding(
                graph,
                "CLOUDG-IAM-306",
                vault,
                _key(graph, vault),
                severity=Severity.MEDIUM,
                description=f"Key Vault {_label(graph, vault)} uses access policies; {names} "
                "can write the vault (Microsoft.KeyVault/vaults/write), add themselves to the "
                "access policy and read its secrets, keys and certificates.",
                evidence=f"vaults/write holders: {names}",
                remediation="Switch the vault to the Azure RBAC permission model, or remove "
                "vaults/write from these principals.",
            )
        )
    return out


def _eligible_tier_zero(graph: IdentityGraph) -> list[Finding]:
    """CLOUDG-IAM-307: PIM-eligible holders of tier-zero directory roles (INFO)."""
    eligible: dict[str, set[str]] = defaultdict(set)
    for u, v, data in _azure_edges(graph, _K.MEMBER_OF):
        if data.get("pim_eligible") and v in graph.tier_zero:
            eligible[v].add(u)
    out = []
    for role, who in sorted(eligible.items()):
        names = ", ".join(sorted(_label(graph, w) for w in who))
        out.append(
            _finding(
                graph,
                "CLOUDG-IAM-307",
                role,
                _key(graph, role),
                severity=Severity.INFO,
                title=f"{len(who)} PIM-eligible holder(s) of {_label(graph, role)}",
                description=f"{len(who)} principal(s) can activate the tier-zero role "
                f"{_label(graph, role)} through PIM: {names}. Counted apart from active "
                "holders; activation depends on the role's PIM settings.",
                evidence=f"eligible: {names}",
                remediation="Keep tier-zero eligibility to a small, reviewed set and require "
                "approval and MFA on activation.",
            )
        )
    return out


_FINDING_RULES = (
    _owned_privileged_sps,
    _credential_adders,
    _external_apps,
    _broad_federation,
    _controllable_identities,
    _key_vault_writers,
    _eligible_tier_zero,
)
