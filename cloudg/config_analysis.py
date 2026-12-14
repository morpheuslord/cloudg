"""The ``analysis`` section of config.yaml (re-exported by :mod:`cloudg.config`).

It lives in its own module so cloudg/config.py stays a readable size; import it
from :mod:`cloudg.config` as before, where it is still listed in ``__all__``.
"""

from __future__ import annotations

from pydantic import BaseModel, Field

__all__ = ["AnalysisConfig"]


class AnalysisConfig(BaseModel):
    """Opt-in identity, attack-path and port analyses (all off by default).

    When any of them is on, `cloudg run` and `cloudg map` also write the
    files `cloudg paths` writes (identity-graph.json, attack-paths.json,
    paths-findings.json, and reachability-exact.json with exact_reachability)
    into their output directory. Existing files and findings are never
    changed: the new findings go to paths-findings.json only. See
    docs/ANALYSIS.md.
    """

    identity_paths: bool = Field(
        default=False,
        description="Derive who-can-become-whom identity edges (AWS IAM, Azure RBAC and "
        "Entra, GCP IAM): identity-graph.json and the CLOUDG-IAM-* findings",
    )
    attack_paths: bool = Field(
        default=False,
        description="Rank attack paths from internet entry points and principals to crown "
        "jewels: attack-paths.json and the CLOUDG-PATH-* findings",
    )
    port_reachability: bool = Field(
        default=False,
        description="Port-aware internet exposure: the ports that reach each node, in "
        "attack-paths.json, and the CLOUDG-NET-001 findings",
    )
    exact_reachability: bool = Field(
        default=False,
        description="Provider-exact internet exposure (rule order and deny rules of AWS "
        "NACLs and security groups, Azure NSGs, GCP firewall rules): reachability-exact.json "
        "and the CLOUDG-NET-002 findings. Implies port_reachability",
    )
    known_accounts_file: str | None = Field(
        default=None,
        description="YAML list of known vendor AWS accounts (the fwd:cloudsec "
        "known_aws_accounts format), kept out of CLOUDG-IAM-005",
    )
    max_hops: int = Field(default=8, ge=1, le=16, description="Longest attack path, in moves")
    top_k: int = Field(
        default=10,
        ge=0,
        le=50,
        description="Most likely attack paths kept besides the best per target",
    )

    @property
    def enabled(self) -> bool:
        """True when any of the analyses is switched on."""
        return (
            self.identity_paths
            or self.attack_paths
            or self.port_reachability
            or self.exact_reachability
        )
