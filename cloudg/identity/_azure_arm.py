"""Azure RBAC, Key Vault, managed identity and federation edges of the Azure deriver.

Private helper of :mod:`cloudg.identity.azure`. Role assignments are matched
against the ``arm_rules`` of ``data/azure_primitives.yaml`` (wildcards and
``notActions`` honoured) and expanded down the scope tree; deny assignments
mark an edge ``possibly_denied`` rather than dropping it. Sources:
https://securitylabs.datadoghq.com/articles/escalating-privileges-to-read-secrets-with-azure-key-vault-access-policies.md ,
https://microsoft.github.io/Azure-Threat-Research-Matrix/CredentialAccess/AZT601/AZT601 ,
https://dirkjanm.io/persisting-with-federated-credentials-entra-apps-managed-identities/ .
"""

from __future__ import annotations

from typing import Any, Iterator

from cloudg.identity._azure_base import _DeriverBase
from cloudg.identity._azure_inventory import (
    _AZ,
    _KEY_VAULT,
    _UAMI_FIC,
    _ev,
    _Grant,
    _high_scope,
    _identity_kind,
    _norm,
    _permits,
    _rtype,
    _vault_mode,
)
from cloudg.identity._azure_tables import _ArmRule
from cloudg.identity.model import (
    CONFIDENCE_CONDITIONAL,
    CONFIDENCE_DEFINITE,
    IdentityEdgeKind,
)
from cloudg.schema.models import AssetType, CloudAsset

_K = IdentityEdgeKind


class _ArmEdges(_DeriverBase):
    """Azure RBAC grants, Key Vault access policies, workload identities, federation."""

    def _arm_edges(self) -> None:
        for grant in self.grants:
            for rule in self.t.arm_rules:
                if self._matches(rule, grant):
                    self._apply_rule(rule, grant)
                    self._note_arm_privilege(rule, grant)

    @staticmethod
    def _matches(rule: _ArmRule, grant: _Grant) -> bool:
        md = grant.definition
        if md and (md.get("actions") or md.get("data_actions")):
            return _definition_matches(rule, md)
        return grant.role_name in rule.roles or grant.role_id in rule.role_ids

    def _grant_opts(self, rule: _ArmRule, grant: _Grant, target: str) -> dict[str, Any]:
        return {
            "eligible": grant.eligible,
            "confidence": CONFIDENCE_CONDITIONAL if grant.conditional else CONFIDENCE_DEFINITE,
            "denied": self._denied(grant.principal, target, rule.actions + rule.data_actions),
            "evidence": _ev(role=grant.role_name, scope=grant.scope_ref),
            "url": rule.source,
        }

    def _apply_rule(self, rule: _ArmRule, grant: _Grant) -> None:
        role = grant.role_name or grant.role_id
        if rule.target == "scope":
            node = self.scope_node(grant.scope, grant.scope_ref)
            text = f"{role} at {grant.scope_ref}"
            opts = self._grant_opts(rule, grant, grant.scope)
            self.edge(grant.principal, node, rule.kind, rule.id, text, **opts)
        else:
            for asset in self._rule_resources(rule, grant.scope):
                self._resource_edge(rule, grant, asset, rule.kind)
        if rule.expand_admin:
            for asset in self.resources:
                if self._identity_bearing(asset) and self.covers(
                    grant.scope, _norm(asset.arn or "")
                ):
                    self._resource_edge(rule, grant, asset, _K.ADMIN_TO)

    def _resource_edge(
        self, rule: _ArmRule, grant: _Grant, asset: CloudAsset, kind: IdentityEdgeKind
    ) -> None:
        role = grant.role_name or grant.role_id
        opts = self._grant_opts(rule, grant, _norm(asset.arn or ""))
        text = f"{role} at {grant.scope_ref} over {asset.name}"
        self.edge(grant.principal, self.inv.node_of(asset), kind, rule.id, text, **opts)

    def _identity_bearing(self, asset: CloudAsset) -> bool:
        return bool(_identity_kind(asset)) or _rtype(asset) in self.t.identity_types

    def _rule_resources(self, rule: _ArmRule, scope: str) -> Iterator[CloudAsset]:
        for asset in self.resources:
            if _rtype(asset) not in rule.resource_types:
                continue
            if rule.needs_identity and not _identity_kind(asset):
                continue
            if rule.vault_mode and _vault_mode(asset) != rule.vault_mode:
                continue
            if self.covers(scope, _norm(asset.arn or "")):
                yield asset

    def _note_arm_privilege(self, rule: _ArmRule, grant: _Grant) -> None:
        if rule.id not in ("A21", "AZ-OWNER") or not _high_scope(grant.scope):
            return
        suffix = " (eligible)" if grant.eligible else ""
        self.privileged[grant.principal].add(f"{grant.role_name} at {grant.scope_ref}{suffix}")

    def _denied(self, principal: str, target: str, actions: tuple[str, ...]) -> bool:
        for deny in self.denies:
            applies = target == deny.scope or (deny.children and self.covers(deny.scope, target))
            if not applies or principal in deny.excluded:
                continue
            if not (deny.everyone or principal in deny.principals):
                continue
            if any(_permits(deny.actions, deny.not_actions, a) for a in actions):
                return True
        return False

    # Key Vault access policies, workload identities, federation

    def _key_vault_policy_edges(self) -> None:
        for fact in self.inv.facts_of("GRANTS_ACCESS"):
            vault = self.inv.asset(fact.target)
            if (
                vault is None
                or _rtype(vault) != _KEY_VAULT
                or _vault_mode(vault) != "access_policy"
            ):
                continue
            secrets = {str(s).lower() for s in fact.props.get("secrets") or []}
            if secrets & {"get", "list", "all"}:
                self.edge(
                    fact.source,
                    fact.target or "",
                    _K.CAN_READ_SECRETS,
                    "AZ-KV-POLICY",
                    f"Key Vault access policy on {vault.name} allows secret reads",
                    evidence=_ev(secrets=sorted(secrets)),
                    url=self.t.url("key_vault_access_policies"),
                )

    def _runs_as_edges(self) -> None:
        for asset in self.resources:
            ident = asset.metadata.get("identity")
            if not isinstance(ident, dict):
                continue
            for uami in ident.get("user_assigned") or []:
                target = self.inv.resolve(uami)
                if target:
                    self.edge(
                        self.inv.node_of(asset),
                        target,
                        _K.RUNS_AS,
                        "AZ-MI-USER",
                        f"{asset.name} runs with user-assigned identity {self.name(target)}",
                        url=self.t.url("managed_identity_theft"),
                    )

    def _federation_edges(self) -> None:
        for asset in self.inv.assets:
            if asset.asset_type == AssetType.APP_REGISTRATION:
                for fic in asset.metadata.get("federated_credentials") or []:
                    self._federation_edge(fic.get("issuer"), fic.get("subject"), asset)
            elif _rtype(asset) == _UAMI_FIC:
                parent = (asset.arn or "").rsplit("/", 2)[0]
                identity = self.inv.asset(self.inv.resolve(parent))
                if identity is not None:
                    md = asset.metadata
                    self._federation_edge(md.get("issuer"), md.get("subject"), identity)

    def _federation_edge(self, issuer: Any, subject: Any, identity: CloudAsset) -> None:
        issuer_s = str(issuer or "").strip().rstrip("/")
        if not issuer_s:
            return
        subject_s = str(subject or "")
        node = f"oidc:{issuer_s.split('://', 1)[-1]}|sub:{subject_s}"
        if node not in self.g.graph:
            host = issuer_s.split("://", 1)[-1].split("/", 1)[0].lower()
            self.g.add_node(
                node,
                provider=_AZ.value,
                name=f"{issuer_s} ({subject_s or 'any subject'})",
                kind="federated_subject",
                issuer=issuer_s,
                subject=subject_s,
                external=True,
                shared_issuer=host in self.t.shared_issuers,
                broad_subject=self._broad(subject_s),
            )
        self.edge(
            node,
            self.inv.node_of(identity),
            _K.CAN_FEDERATE,
            "A31",
            f"federated credential: tokens from {issuer_s} for {subject_s} sign in as "
            f"{identity.name}",
            url=self.t.url("federated_credentials"),
        )

    def _broad(self, subject: str) -> bool:
        low = subject.lower()
        return not low or any(
            low.endswith(m) if m.startswith(":") else m in low for m in self.t.broad_markers
        )


def _definition_matches(rule: _ArmRule, md: dict[str, Any]) -> bool:
    """Whether a collected role definition holds one of the rule's actions.

    A ``literal`` rule (the ``*`` of Owner) needs the action string itself, so
    a definition that only grants ``Microsoft.Compute/*`` is not an owner.
    """
    if rule.literal:
        held = {str(a).lower() for a in md.get("actions") or []}
        return any(a in held for a in rule.actions)
    return any(_permits(md.get("actions"), md.get("not_actions"), a) for a in rule.actions) or any(
        _permits(md.get("data_actions"), md.get("not_data_actions"), a) for a in rule.data_actions
    )
