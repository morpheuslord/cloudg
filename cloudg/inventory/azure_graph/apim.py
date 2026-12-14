"""Extractors for API Management.

APIs, backends (``SERVES_TRAFFIC_TO`` the Functions, App Service, Logic
Apps or hosts behind them), products, named values (``READS_FROM`` Key
Vault), self-hosted gateways, OAuth / OpenID servers, and API / service
policies: ``validate-jwt`` and ``validate-azure-ad-token`` become
``AUTHORIZER`` assets, and ``set-backend-service`` routes are followed.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any, Callable

from cloudg.inventory.aws_services._base import rel
from cloudg.inventory.azure_graph.helpers import (
    _get,
    _list,
    _lower,
    _path,
    _rid,
    host_of,
    parent_resource_id,
)
from cloudg.inventory.azure_graph.integration import _set_md_later, arm_id_of
from cloudg.inventory.azure_graph.registry import (
    _Draft,
    extractor,
    relation_row,
)
from cloudg.schema.models import EdgeType

if TYPE_CHECKING:
    from cloudg.inventory.azure_graph.builder import AzureAssetBuilder


_MAX_POLICY_CHARS = 200_000

_JWT_RE = re.compile(r"<validate-(jwt|azure-ad-token)\b(.*?)(?:/>|</validate-\1>)", re.S | re.I)
# A name never starts in the middle of a run of name characters: if it
# could match from there, it could from the start of the run, which
# findall tries first. Without the lookbehind, a long run with no "="
# after it was re-read from every one of its characters.
_ATTR_RE = re.compile(r'(?<![a-zA-Z-])([a-zA-Z-]+)\s*=\s*"([^"]*)"')
_BACKEND_RE = re.compile(r"<set-backend-service\b([^>]*)>", re.I)
_SEND_RE = re.compile(r"<send-request\b.*?<set-url>\s*([^<\s]+)\s*</set-url>", re.S | re.I)
_URL_RE = re.compile(r'url="([^"]+)"', re.I)

# The opening tags of the three element patterns above, and what can close them
_JWT_OPEN_RE = re.compile(r"<validate-(jwt|azure-ad-token)\b", re.I)
_JWT_END_RES = {
    kind: re.compile(rf"</validate-{kind}>", re.I) for kind in ("jwt", "azure-ad-token")
}
_BACKEND_OPEN_RE = re.compile(r"<set-backend-service\b", re.I)
_SEND_OPEN_RE = re.compile(r"<send-request\b", re.I)
_SET_URL_RE = re.compile(r"<set-url>\s*[^<\s]+\s*</set-url>", re.I)


def _attrs(text: str) -> dict[str, str]:
    return {k.lower(): v for k, v in _ATTR_RE.findall(text)}


def _last_start(pattern: re.Pattern[str], text: str) -> int:
    """Where the last match of ``pattern`` in ``text`` starts, or -1."""
    last = -1
    for match in pattern.finditer(text):
        last = match.start()
    return last


def _find_elements(
    pattern: re.Pattern[str],
    opener: re.Pattern[str],
    text: str,
    closes: Callable[[re.Match[str]], bool],
) -> list[Any]:
    """``pattern.findall(text)``, without retrying tags that cannot close.

    ``pattern`` starts with ``opener`` and its lazy body runs to the first
    closing text. findall tried it from every opening tag, and one with no
    closing text after it read on to the end of the policy, so a policy of
    opening tags alone took time in the square of its length. ``closes``
    says, from precomputed positions, whether any closing text follows an
    opening tag; only those are matched, and each match reads up to its own
    end, which the next one starts after.
    """
    found: list[Any] = []
    resume = 0
    for opened in opener.finditer(text):
        if opened.start() < resume or not closes(opened):
            continue
        match = pattern.match(text, opened.start())
        if match is None:
            continue
        found.append(match.groups() if pattern.groups > 1 else match.group(1))
        resume = match.end()
    return found


def _jwt_blocks(xml: str) -> list[Any]:
    """``_JWT_RE.findall(xml)``: (kind, body) of every validate-jwt / azure-ad-token block."""
    self_close = xml.rfind("/>")
    ends = {kind: _last_start(end, xml) for kind, end in _JWT_END_RES.items()}
    fallback = max(ends.values())

    def closes(opened: re.Match[str]) -> bool:
        end = ends.get(opened.group(1).lower(), fallback)
        return max(self_close, end) >= opened.end()

    return _find_elements(_JWT_RE, _JWT_OPEN_RE, xml, closes)


def _backend_tags(xml: str) -> list[Any]:
    """``_BACKEND_RE.findall(xml)``: the attribute text of every set-backend-service tag."""
    last = xml.rfind(">")
    return _find_elements(_BACKEND_RE, _BACKEND_OPEN_RE, xml, lambda o: last >= o.end())


def _send_urls(xml: str) -> list[Any]:
    """``_SEND_RE.findall(xml)``: the set-url of every send-request."""
    last = _last_start(_SET_URL_RE, xml)
    return _find_elements(_SEND_RE, _SEND_OPEN_RE, xml, lambda o: last >= o.end())


def _api_hosts(d: _Draft, b: "AzureAssetBuilder", url: Any) -> None:
    host = host_of(url)
    d.add(
        rel(host, EdgeType.LOAD_BALANCER_TARGET, "SERVES_TRAFFIC_TO", description="API backend URL")
    )


@extractor("microsoft.apimanagement/service/apis")
def _x_apim_api(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    service = parent_resource_id(d.id)
    d.name = _get(p, "displayName") or d.name
    d.md.update(
        {
            "api_type": _get(p, "type") or _get(p, "apiType"),
            "path": _get(p, "path"),
            "protocols": _list(_get(p, "protocols")),
            "service_url": _get(p, "serviceUrl"),
            "subscription_required": _get(p, "subscriptionRequired"),
            "revision": _get(p, "apiRevision"),
            "is_current": _get(p, "isCurrent"),
            "service_id": service,
        }
    )
    _api_hosts(d, b, _get(p, "serviceUrl"))
    parent = b.draft(service)
    if parent is not None and parent.exposed:
        d.exposed = True


class _PolicyDocument:
    """One APIM policy document, read for relations and flags (never stored itself).

    Args:
        b: The subscription's builder.
        owner: The API or service the policy belongs to.
        service: The APIM service, used to resolve ``backend-id`` routes.
        xml: Policy XML; anything past ``_MAX_POLICY_CHARS`` is ignored.
    """

    def __init__(self, b: "AzureAssetBuilder", owner: str, service: str | None, xml: str) -> None:
        self.b = b
        self.owner = owner
        self.service = service
        self.xml = xml[:_MAX_POLICY_CHARS]

    def jwt_validations(self) -> list[dict[str, Any]]:
        """Every ``validate-jwt`` / ``validate-azure-ad-token`` block."""
        jwt = []
        for kind, body in _jwt_blocks(self.xml):
            attrs = _attrs(body.split(">", 1)[0])
            idps = [host_of(u) for u in _URL_RE.findall(body)]
            jwt.append(
                {
                    "kind": f"validate-{kind.lower()}",
                    "header": attrs.get("header-name"),
                    "tenant_id": attrs.get("tenant-id"),
                    "openid_hosts": [h for h in dict.fromkeys(idps) if h],
                }
            )
        return jwt

    def add_authorizer(self, jwt: list[dict[str, Any]]) -> None:
        """A synthetic AUTHORIZER asset the owner DEPENDS_ON."""
        authorizer = f"{self.owner}/authorizers/jwt"
        self.b.add_row(
            {
                "id": authorizer,
                "name": "JWT validation",
                "type": "microsoft.apimanagement/service/apis/authorizers",
                "subscriptionId": self.b.subscription_id,
                "properties": {"validations": jwt},
            },
            synthetic=True,
        )
        self.b.defer(
            self.owner,
            rel(authorizer, EdgeType.REFERENCES, "DEPENDS_ON", description="authorizer"),
        )

    def follow_backends(self) -> None:
        """``set-backend-service`` routes by backend ID or base URL; templated ones are skipped."""
        for match in _backend_tags(self.xml):
            attrs = _attrs(match)
            backend = attrs.get("backend-id")
            if backend and self.service and "@" not in backend and "{" not in backend:
                self.b.defer(
                    self.owner,
                    rel(
                        f"{self.service}/backends/{backend}",
                        EdgeType.LOAD_BALANCER_TARGET,
                        "SERVES_TRAFFIC_TO",
                        description="set-backend-service",
                    ),
                )
            base = attrs.get("base-url")
            if base and "{" not in base and "@" not in base:
                self.b.defer(
                    self.owner,
                    rel(host_of(base), EdgeType.LOAD_BALANCER_TARGET, "SERVES_TRAFFIC_TO"),
                )

    def follow_send_requests(self) -> None:
        """Hosts called by ``send-request`` with a fixed URL."""
        for url in _send_urls(self.xml):
            if "{" not in url and "@" not in url:
                self.b.defer(
                    self.owner,
                    rel(host_of(url), EdgeType.INVOKES, "INVOKES", description="send-request"),
                )

    def flags(self) -> dict[str, Any]:
        """Which protections the policy turns on (None rather than False when absent)."""
        lowered = self.xml.lower()
        return {
            "ip_filter": "<ip-filter" in lowered or None,
            "rate_limited": "<rate-limit" in lowered or "<quota" in lowered or None,
            "managed_identity_auth": "<authentication-managed-identity" in lowered or None,
        }

    def relations(self) -> dict[str, Any]:
        """Add the policy's relations to the builder and return its metadata."""
        md: dict[str, Any] = {}
        jwt = self.jwt_validations()
        if jwt:
            md["jwt_validation"] = jwt
            self.add_authorizer(jwt)
        self.follow_backends()
        self.follow_send_requests()
        md.update(self.flags())
        return md


def _policy_relations(
    b: "AzureAssetBuilder", owner: str, service: str | None, xml: str
) -> dict[str, Any]:
    """Relations / metadata of one APIM policy document (never stored itself)."""
    return _PolicyDocument(b, owner, service, xml).relations()


@relation_row(
    "microsoft.apimanagement/service/apis/policies", "microsoft.apimanagement/service/policies"
)
def _apim_policy(row: dict[str, Any], b: "AzureAssetBuilder") -> None:
    xml = _get(row.get("properties") or {}, "value")
    owner = parent_resource_id(row.get("id"))
    if not isinstance(xml, str) or not owner:
        return
    # service-level policy: the owner is the service; API policy: the API's parent
    service_level = str(row.get("type", "")).lower().endswith("/service/policies")
    service = owner if service_level else parent_resource_id(owner)
    _set_md_later(b, owner, _policy_relations(b, owner, service, xml))


@extractor("microsoft.apimanagement/service/apis/authorizers")
def _x_apim_authorizer(d: _Draft, b: "AzureAssetBuilder") -> None:
    validations = _get(d.props, "validations") or []
    d.md["validations"] = validations
    for v in validations:
        for host in v.get("openid_hosts") or []:
            d.add(rel(host, EdgeType.REFERENCES, "DEPENDS_ON", description="OpenID configuration"))


@extractor("microsoft.apimanagement/service/backends")
def _x_apim_backend(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    target = arm_id_of(_get(p, "resourceId"))
    d.md.update(
        {
            "url": _get(p, "url"),
            "protocol": _get(p, "protocol"),
            "backend_type": _get(p, "type"),
            "resource_id": target,
            "validate_certificate_chain": _path(p, "tls", "validateCertificateChain"),
            "circuit_breaker": bool(_get(p, "circuitBreaker")),
        }
    )
    d.add(
        rel(
            target,
            EdgeType.LOAD_BALANCER_TARGET,
            "SERVES_TRAFFIC_TO",
            description="backend resource",
        )
    )
    if not target:
        _api_hosts(d, b, _get(p, "url"))
    for member in _list(_path(p, "pool", "services")):
        d.add(
            rel(
                _rid(member),
                EdgeType.LOAD_BALANCER_TARGET,
                "SERVES_TRAFFIC_TO",
                description="pool member",
            )
        )
    # credentials are header / query names only; never keep their values
    d.props = {k: v for k, v in p.items() if _lower(k) != "credentials"}


@extractor("microsoft.apimanagement/service/products")
def _x_apim_product(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    d.name = _get(p, "displayName") or d.name
    d.md.update(
        {
            "state": _get(p, "state"),
            "subscription_required": _get(p, "subscriptionRequired"),
            "approval_required": _get(p, "approvalRequired"),
        }
    )


@relation_row("microsoft.apimanagement/service/products/apis")
def _apim_product_api(row: dict[str, Any], b: "AzureAssetBuilder") -> None:
    product = parent_resource_id(row.get("id"))
    service = parent_resource_id(product)
    name = row.get("name") or str(row.get("id", "")).rsplit("/", 1)[-1]
    if product and service:
        b.defer(product, rel(f"{service}/apis/{name}", EdgeType.REFERENCES, "DEPENDS_ON"))


@extractor("microsoft.apimanagement/service/namedvalues")
def _x_apim_named_value(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    secret_id = _path(p, "keyVault", "secretIdentifier")
    d.md.update(
        {
            "secret": _get(p, "secret"),
            "key_vault_secret": secret_id,
            "display_name": _get(p, "displayName"),
        }
    )
    d.add(
        rel(host_of(secret_id), EdgeType.REFERENCES, "READS_FROM", description="Key Vault secret")
    )
    d.props = {k: v for k, v in p.items() if _lower(k) != "value"}


@extractor("microsoft.apimanagement/service/gateways")
def _x_apim_gateway(d: _Draft, b: "AzureAssetBuilder") -> None:
    d.md["self_hosted"] = True
    d.md["location"] = _path(d.props, "locationData", "name")


@extractor(
    "microsoft.apimanagement/service/authorizationservers",
    "microsoft.apimanagement/service/openidconnectproviders",
)
def _x_apim_idp(d: _Draft, b: "AzureAssetBuilder") -> None:
    p = d.props
    for key in ("authorizationEndpoint", "tokenEndpoint", "metadataEndpoint"):
        d.add(rel(host_of(_get(p, key)), EdgeType.REFERENCES, "DEPENDS_ON", description=key))
    d.props = {k: v for k, v in p.items() if "secret" not in k.lower()}
