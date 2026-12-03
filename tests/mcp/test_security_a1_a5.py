"""Regression tests for two MCP layer security fixes.

A1: an unexpected handler exception must never reach the client as raw
text. The client gets a fixed message with a short ref, and the server log
keeps the full exception under the same ref. Errors cloudg raises on purpose
(``InvalidArgumentsError``, ``NotFoundError`` and friends) keep their
curated message and ``data``.

A5: resource access rules are checked on the URI as sent (with pseudonyms)
and on the URI with the real values restored, so a deny rule written
against real names also stops a request that names the asset by its token.

Every stub handler raises its exception directly: nothing here depends on a
timeout, a deadline or a sleep.
"""

from __future__ import annotations

import json
import logging
import re
from typing import Any
from urllib.parse import quote

import pytest

from cloudg.mcp.context import Principal
from cloudg.mcp.core import (
    AccessDeniedError,
    InvalidArgumentsError,
    MCPLayerError,
    NotFoundError,
    PromptArgument,
    Registry,
    ResourceTemplateSpec,
)
from cloudg.mcp.layer import CloudGMCPLayer
from cloudg.mcp.middleware import CachingMiddleware
from cloudg.mcp.policy import Policy, idents_with_uri

ARN = "arn:aws:iam::123456789012:role/prod-admin"
PATH = "/home/alice/.aws/credentials"
SECRET_TEXT = f"cannot open {PATH} for {ARN}"
REF_RE = re.compile(r"internal error \(ref ([0-9a-f]{8})\)\. The server log has the details\.$")
PROFILES = [None, "open", "strict"]
CALLER = Principal(id="mallory", roles={"default"})


class _Unprintable(Exception):
    """An exception whose text itself blows up when rendered."""

    def __str__(self) -> str:
        raise RuntimeError(f"str() exploded near {ARN}")


def _registry(seen: list[Any]) -> Registry:
    """A small registry of stubs; ``seen`` collects what handlers received."""
    reg = Registry()

    @reg.tool(category="test")
    def lookup(ctx: Any, name: str) -> dict:
        """Echo a name back (strict pseudonymises ``resource_name``)."""
        return {"resource_name": name}

    @reg.tool(category="test")
    def crash(ctx: Any, kind: str = "value") -> dict:
        """Raise an unexpected exception quoting a path and an ARN."""
        errors: dict[str, BaseException] = {
            "value": ValueError(SECRET_TEXT),
            "key": KeyError(SECRET_TEXT),
            "os": FileNotFoundError(2, "No such file or directory", PATH),
            "multiline": RuntimeError(f"line one\n{ARN}\n\x00{PATH}"),
            "huge": RuntimeError(ARN * 5000),
            "empty": RuntimeError(),
            "unprintable": _Unprintable(),
        }
        raise errors[kind]

    @reg.tool(category="test")
    def curated(ctx: Any, severity: str) -> dict:
        """Fail on purpose with a curated message and suggestions in data."""
        raise InvalidArgumentsError(
            f"Unknown severity '{severity}'", data={"did_you_mean": ["high", "critical"]}
        )

    @reg.tool(category="test")
    def missing(ctx: Any) -> dict:
        """Fail on purpose with a not-found error."""
        raise NotFoundError("Asset not found")

    @reg.resource_template("cloudg://assets/{+ref}", category="test")
    def asset(ctx: Any, ref: str) -> dict:
        seen.append(ref)
        return {"ref": ref}

    @reg.resource_template("cloudg://crash/{ref}", category="test")
    def crash_template(ctx: Any, ref: str) -> dict:
        raise ValueError(f"{SECRET_TEXT} ({ref})")

    @reg.resource("cloudg://static/crash", category="test")
    def crash_static(ctx: Any) -> dict:
        raise OSError(SECRET_TEXT)

    @reg.resource("cloudg://static/curated", category="test")
    def curated_static(ctx: Any) -> dict:
        raise InvalidArgumentsError("Dataset 'x' is not loaded", data={"loaded": ["sample"]})

    @reg.resource("cloudg://static/curated-free", category="test")
    def free_static(ctx: Any) -> dict:
        seen.append("static")
        return {"ok": True}

    @reg.prompt(category="test", arguments=[PromptArgument("ref", required=True)])
    def crash_prompt(ctx: Any, ref: str) -> str:
        raise RuntimeError(f"{SECRET_TEXT} ({ref})")

    @reg.prompt(category="test")
    def curated_prompt(ctx: Any) -> str:
        raise InvalidArgumentsError("Unknown framework 'pci'", data={"did_you_mean": ["pci-dss"]})

    return reg


def _layer(policy: Any = None, seen: list[Any] | None = None) -> CloudGMCPLayer:
    return CloudGMCPLayer(
        policy=policy, workspace=object(), registry=_registry(seen if seen is not None else [])
    )


def _ref_from(message: str) -> str:
    match = REF_RE.search(message)
    assert match, message
    return match.group(1)


def _logged(caplog: pytest.LogCaptureFixture, ref: str) -> logging.LogRecord:
    hits = [r for r in caplog.records if f"(ref {ref})" in r.getMessage()]
    assert len(hits) == 1, [r.getMessage() for r in caplog.records]
    record = hits[0]
    assert record.levelno == logging.ERROR and record.name == "cloudg.mcp"
    assert record.exc_info and record.exc_info[1] is not None
    return record


def _assert_clean(payload: Any) -> None:
    dumped = json.dumps(payload, default=str)
    for leak in (ARN, PATH, "123456789012", "ValueError", "RuntimeError", "Traceback"):
        assert leak not in dumped, (leak, dumped)


# ---------------------------------------------------------------------------
# A1: unexpected exceptions
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("profile", PROFILES)
async def test_tool_crash_returns_generic_error_and_logs_full_text(profile, caplog):
    layer = _layer(profile)
    with caplog.at_level(logging.ERROR, logger="cloudg.mcp"):
        res = await layer.call_tool("crash", {}, principal=CALLER)
    assert res.is_error and len(res.content) == 1
    text = res.content[0].text
    assert text.startswith("Tool failed with an internal error")
    ref = _ref_from(text)
    assert res.meta["cloudg/error_code"] == "handler_error"
    assert res.meta["cloudg/error_data"] == {"error_ref": ref}
    _assert_clean({"text": text, "meta": res.meta, "structured": res.structured})
    record = _logged(caplog, ref)
    assert str(record.exc_info[1]) == SECRET_TEXT and ARN in caplog.text and PATH in caplog.text
    assert "crash" in record.getMessage()


@pytest.mark.parametrize("profile", PROFILES)
@pytest.mark.parametrize("uri", ["cloudg://crash/x", "cloudg://static/crash"])
async def test_resource_crash_returns_generic_error_and_logs_full_text(profile, uri, caplog):
    layer = _layer(profile)
    with caplog.at_level(logging.ERROR, logger="cloudg.mcp"):
        with pytest.raises(MCPLayerError) as caught:
            await layer.read_resource(uri, principal=CALLER)
    err = caught.value
    assert type(err) is MCPLayerError and err.code == -32603
    assert err.message.startswith("Resource failed with an internal error")
    ref = _ref_from(err.message)
    assert err.data == {"error_ref": ref} and str(err) == err.message
    assert err.__cause__ is None and err.__suppress_context__
    _assert_clean({"message": err.message, "data": err.data})
    record = _logged(caplog, ref)
    assert SECRET_TEXT in str(record.exc_info[1])


@pytest.mark.parametrize("profile", PROFILES)
async def test_prompt_crash_returns_generic_error_and_logs_full_text(profile, caplog):
    layer = _layer(profile)
    with caplog.at_level(logging.ERROR, logger="cloudg.mcp"):
        with pytest.raises(MCPLayerError) as caught:
            await layer.get_prompt("crash_prompt", {"ref": "web-1"}, principal=CALLER)
    err = caught.value
    assert err.message.startswith("Prompt failed with an internal error")
    ref = _ref_from(err.message)
    assert err.data == {"error_ref": ref}
    _assert_clean({"message": err.message, "data": err.data})
    assert "web-1" not in err.message
    assert SECRET_TEXT in str(_logged(caplog, ref).exc_info[1])


@pytest.mark.parametrize(
    "kind", ["value", "key", "os", "multiline", "huge", "empty", "unprintable"]
)
async def test_every_kind_of_tool_exception_is_hidden(kind, caplog):
    layer = _layer("open")  # no output transforms: nothing else would hide a leak
    with caplog.at_level(logging.ERROR, logger="cloudg.mcp"):
        res = await layer.call_tool("crash", {"kind": kind}, principal=CALLER)
    text = res.content[0].text
    assert res.is_error and len(text) < 200 and "\n" not in text and "\x00" not in text
    _assert_clean({"text": text, "meta": res.meta})
    _logged(caplog, _ref_from(text))


async def test_refs_are_unique_per_failure(caplog):
    layer = _layer()
    with caplog.at_level(logging.ERROR, logger="cloudg.mcp"):
        refs = {_ref_from((await layer.call_tool("crash", {})).content[0].text) for _ in range(25)}
    assert len(refs) == 25
    for ref in refs:
        _logged(caplog, ref)


async def test_crash_with_logging_silenced_still_hides_the_text(caplog):
    layer = _layer("open")
    with caplog.at_level(logging.CRITICAL, logger="cloudg.mcp"):
        res = await layer.call_tool("crash", {}, principal=CALLER)
    _assert_clean({"text": res.content[0].text})
    assert REF_RE.search(res.content[0].text)
    assert SECRET_TEXT not in caplog.text  # below the level: not logged, still not leaked


@pytest.mark.parametrize("profile", PROFILES)
async def test_curated_tool_errors_keep_their_message_and_data(profile, caplog):
    layer = _layer(profile)
    with caplog.at_level(logging.ERROR, logger="cloudg.mcp"):
        res = await layer.call_tool("curated", {"severity": "hgih"}, principal=CALLER)
        gone = await layer.call_tool("missing", {}, principal=CALLER)
    assert res.is_error and res.content[0].text == "Unknown severity 'hgih'"
    assert res.meta["cloudg/error_code"] == InvalidArgumentsError.code
    assert res.meta["cloudg/error_data"] == {"did_you_mean": ["high", "critical"]}
    assert gone.is_error and gone.content[0].text == "Asset not found"
    assert "ref " not in res.content[0].text + gone.content[0].text
    assert not caplog.records  # deliberate errors are not server faults


async def test_bad_arguments_keep_their_validation_message():
    res = await _layer().call_tool("curated", {"severity": 3, "extra": True}, principal=CALLER)
    assert res.is_error and "internal error" not in res.content[0].text


@pytest.mark.parametrize("profile", PROFILES)
async def test_curated_resource_and_prompt_errors_keep_their_message(profile):
    layer = _layer(profile)
    with pytest.raises(InvalidArgumentsError) as caught:
        await layer.read_resource("cloudg://static/curated", principal=CALLER)
    assert caught.value.message == "Dataset 'x' is not loaded"
    assert caught.value.data == {"loaded": ["sample"]}
    with pytest.raises(InvalidArgumentsError) as caught:
        await layer.get_prompt("curated_prompt", {}, principal=CALLER)
    assert caught.value.message == "Unknown framework 'pci'"
    assert caught.value.data == {"did_you_mean": ["pci-dss"]}
    with pytest.raises(NotFoundError, match="Unknown resource"):
        await layer.read_resource("cloudg://nope", principal=CALLER)


# ---------------------------------------------------------------------------
# A5: access checks on the restored URI
# ---------------------------------------------------------------------------


def _strict(*, hide_denied: bool = False, **rules: Any) -> Policy:
    return Policy.load({"extends": "strict", "name": "a5", "hide_denied": hide_denied, **rules})


async def _token(layer: CloudGMCPLayer, real: str) -> str:
    res = await layer.call_tool("lookup", {"name": real}, principal=CALLER)
    token = res.structured["resource_name"]
    assert token != real and real not in json.dumps(res.structured)
    return token


async def test_deny_on_real_name_stops_a_request_by_token():
    seen: list[Any] = []
    layer = _layer(_strict(deny_resources=["cloudg://assets/bastion*"]), seen)
    token = await _token(layer, "bastion-prod")
    with pytest.raises(AccessDeniedError) as caught:
        await layer.read_resource(f"cloudg://assets/{token}", principal=CALLER)
    assert seen == []  # the handler never ran
    assert "bastion" not in json.dumps({"m": caught.value.message, "d": caught.value.data})
    with pytest.raises(AccessDeniedError):  # the real name is still denied too
        await layer.read_resource("cloudg://assets/bastion-prod", principal=CALLER)
    assert seen == []


async def test_deny_on_real_name_with_hidden_denials():
    seen: list[Any] = []
    layer = _layer(_strict(hide_denied=True, deny_resources=["cloudg://assets/bastion*"]), seen)
    token = await _token(layer, "bastion-prod")
    with pytest.raises((AccessDeniedError, NotFoundError)):
        await layer.read_resource(f"cloudg://assets/{token}", principal=CALLER)
    with pytest.raises(NotFoundError):
        await layer.read_resource("cloudg://assets/bastion-prod", principal=CALLER)
    assert seen == []


async def test_rule_scoped_deny_on_real_name_stops_a_token():
    rule = {
        "name": "no-bastions",
        "match": {"names": ["cloudg://assets/bastion*"]},
        "deny_resources": ["*"],
    }
    seen: list[Any] = []
    layer = _layer(_strict(rules=[rule]), seen)
    token = await _token(layer, "bastion-prod")
    with pytest.raises(AccessDeniedError, match="no-bastions"):
        await layer.read_resource(f"cloudg://assets/{token}", principal=CALLER)
    assert seen == []


async def test_allowed_resource_still_works_through_a_token():
    seen: list[Any] = []
    layer = _layer(_strict(deny_resources=["cloudg://assets/bastion*"]), seen)
    token = await _token(layer, "web-1")
    before = layer.policy.counters["allowed"]
    contents = await layer.read_resource(f"cloudg://assets/{token}", principal=CALLER)
    assert seen == ["web-1"]  # the handler got the real value
    assert contents[0].uri == f"cloudg://assets/{token}"
    assert "web-1" not in contents[0].text and token in contents[0].text
    # one check per read, so rate limits and audit count the read once
    assert layer.policy.counters["allowed"] == before + 1


async def test_allow_list_on_real_names_matches_through_a_token():
    seen: list[Any] = []
    policy = _strict(allow_resources=["cloudg://assets/web-*", "cloudg://static/*"])
    layer = _layer(policy, seen)
    good, bad = await _token(layer, "web-1"), await _token(layer, "bastion-prod")
    await layer.read_resource(f"cloudg://assets/{good}", principal=CALLER)
    with pytest.raises(AccessDeniedError, match="allow list"):
        await layer.read_resource(f"cloudg://assets/{bad}", principal=CALLER)
    assert seen == ["web-1"]


async def test_deny_on_token_form_still_works():
    seen: list[Any] = []
    layer = _layer(_strict(deny_resources=["cloudg://assets/res-*"]), seen)
    token = await _token(layer, "web-1")
    assert token.startswith("res-")
    with pytest.raises(AccessDeniedError):
        await layer.read_resource(f"cloudg://assets/{token}", principal=CALLER)
    assert seen == []


async def test_percent_encoded_token_is_denied_and_allowed_like_the_plain_one():
    seen: list[Any] = []
    layer = _layer(_strict(deny_resources=["cloudg://assets/bastion*"]), seen)
    bad, good = await _token(layer, "bastion-prod"), await _token(layer, "web-1")
    every_char = "".join(f"%{ord(c):02X}" for c in bad)
    with pytest.raises(AccessDeniedError):
        await layer.read_resource(f"cloudg://assets/{every_char}", principal=CALLER)
    await layer.read_resource(f"cloudg://assets/{quote(good, safe='')}", principal=CALLER)
    assert seen == ["web-1"]


@pytest.mark.parametrize(
    "real, deny",
    [
        ("bastión-prod", "cloudg://assets/bastión*"),
        ("堡垒-prod", "cloudg://assets/堡垒*"),
        ("team/bastion-prod", "cloudg://assets/team/*"),
        ("bastion prod", "cloudg://assets/bastion *"),
    ],
)
async def test_unicode_and_odd_real_values_are_denied_through_tokens(real, deny):
    seen: list[Any] = []
    layer = _layer(_strict(deny_resources=[deny]), seen)
    token = await _token(layer, real)
    for uri in (f"cloudg://assets/{token}", f"cloudg://assets/{quote(token, safe='')}"):
        with pytest.raises(AccessDeniedError):
            await layer.read_resource(uri, principal=CALLER)
    assert seen == []


async def test_real_value_that_canonicalises_differently_after_untransform():
    # the restored value carries a percent escape: the deny glob only matches
    # its decoded form, which exists only after the token is reversed
    seen: list[Any] = []
    layer = _layer(_strict(deny_resources=["cloudg://assets/bastion-prod*"]), seen)
    token = await _token(layer, "bastion%2Dprod")
    with pytest.raises(AccessDeniedError):
        await layer.read_resource(f"cloudg://assets/{token}", principal=CALLER)
    assert seen == []


async def test_unknown_token_shaped_value_is_checked_as_sent():
    seen: list[Any] = []
    layer = _layer(_strict(deny_resources=["cloudg://assets/bastion*"]), seen)
    await layer.read_resource("cloudg://assets/res-0000000000", principal=CALLER)
    assert seen == ["res-0000000000"]  # not in the vault: nothing restored, nothing denied


async def test_denial_wins_over_a_refused_input():
    seen: list[Any] = []
    uri = "cloudg://assets/postgres://u:hunter22@db/x"  # the secret guard refuses this
    layer = _layer(_strict(deny_resources=["cloudg://assets/*"]), seen)
    with pytest.raises(AccessDeniedError):
        await layer.read_resource(uri, principal=CALLER)
    assert layer.policy.counters["denied"] == 1
    allowed = _layer(_strict(audit=True), seen)
    with pytest.raises(InvalidArgumentsError, match="secrets") as caught:
        await allowed.read_resource(uri, principal=CALLER)
    assert "hunter22" not in caught.value.message and seen == []
    assert allowed.policy.audit_log[-1]["decision"] == "rejected"
    assert allowed.policy.counters["rejected"] == 1


async def test_policy_without_uri_keyword_still_gets_called():
    class OldPolicy:
        """A duck-typed policy from before concrete URIs were passed."""

        def __init__(self, base: Policy) -> None:
            self.base, self.checked = base, 0

        def __getattr__(self, name: str) -> Any:
            return getattr(self.base, name)

        def check_call(self, spec: Any, principal: Any, arguments: Any = None) -> None:
            self.checked += 1

    seen: list[Any] = []
    layer = _layer(None, seen)
    layer.policy = OldPolicy(_strict())  # type: ignore[assignment]
    token = await _token(layer, "web-1")
    layer.policy.checked = 0  # the token lookup was a checked tool call
    await layer.read_resource(f"cloudg://assets/{token}", principal=CALLER)
    assert layer.policy.checked == 1 and seen == ["web-1"]


def test_idents_with_uri_takes_several_forms():
    spec = ResourceTemplateSpec(
        name="asset", handler=lambda ctx, ref: None, uri_template="cloudg://assets/{+ref}"
    )
    base = ("cloudg://assets/{+ref}", "asset")
    assert idents_with_uri(spec, None) == base
    assert idents_with_uri(spec, ()) == base
    assert idents_with_uri(spec, "") == base
    assert idents_with_uri(spec, "cloudg://assets/a") == idents_with_uri(
        spec, ("cloudg://assets/a",)
    )
    both = idents_with_uri(spec, ("cloudg://assets/res-1", "cloudg://assets/b%2Dx"))
    assert both == (*base, "cloudg://assets/res-1", "cloudg://assets/b%2Dx", "cloudg://assets/b-x")
    same = idents_with_uri(spec, ("cloudg://assets/x", "cloudg://assets/x", base[0]))
    assert same == (*base, "cloudg://assets/x")


def test_decide_with_several_forms_denies_if_any_form_is_denied():
    p = Policy.load({"name": "u", "deny_resources": ["cloudg://assets/bastion*"]})
    spec = ResourceTemplateSpec(
        name="asset", handler=lambda ctx, ref: None, uri_template="cloudg://assets/{+ref}"
    )
    assert p.decide(spec, uri=("cloudg://assets/res-1", "cloudg://assets/web-1"))[0]
    for forms in (
        ("cloudg://assets/res-1", "cloudg://assets/bastion-prod"),
        ("cloudg://assets/bastion-prod", "cloudg://assets/res-1"),
    ):
        assert not p.decide(spec, uri=forms)[0]
        with pytest.raises(AccessDeniedError):
            p.check_call(spec, None, {"ref": "res-1"}, uri=forms)


# ---------------------------------------------------------------------------
# Cache hits run the same URI check as a fresh read
# ---------------------------------------------------------------------------

READER = Principal(id="alice", roles={"default"})


def _cached(policy: Policy, seen: list[Any]) -> tuple[CloudGMCPLayer, CachingMiddleware]:
    cache = CachingMiddleware(ttl=3600, cache_resources=True)
    layer = CloudGMCPLayer(
        policy=policy, workspace=object(), registry=_registry(seen), middleware=[cache]
    )
    return layer, cache


async def _fill(layer: CloudGMCPLayer, cache: CachingMiddleware, uri: str) -> None:
    """Read ``uri`` twice as READER: one miss that fills, then one hit.
    Counters are reset first (the token lookup is a cacheable tool call)."""
    cache.hits = cache.misses = 0
    first = await layer.read_resource(uri, principal=READER)
    again = await layer.read_resource(uri, principal=READER)
    assert again[0].text == first[0].text and (cache.misses, cache.hits) == (1, 1)


async def test_cache_hit_rechecks_a_real_name_deny_added_later():
    seen: list[Any] = []
    allowing = _strict()
    layer, cache = _cached(allowing, seen)
    uri = f"cloudg://assets/{await _token(layer, 'bastion-prod')}"
    await _fill(layer, cache, uri)
    # same vault, so the token still restores; only the rules change
    layer.policy = allowing.derive(audit=True, deny_resources=["cloudg://assets/bastion*"])
    with pytest.raises(AccessDeniedError):
        await layer.read_resource(uri, principal=READER)
    assert cache.hits == 1 and seen == ["bastion-prod"]  # nothing served from the cache
    last = layer.policy.audit_log[-1]
    assert last["decision"] == "denied" and last["kind"] == "resource_template"


async def test_cache_hit_rechecks_a_token_form_deny():
    seen: list[Any] = []
    allowing = _strict()
    layer, cache = _cached(allowing, seen)
    uri = f"cloudg://assets/{await _token(layer, 'web-1')}"
    await _fill(layer, cache, uri)
    layer.policy = allowing.derive(deny_resources=["cloudg://assets/res-*"])
    with pytest.raises(AccessDeniedError):
        await layer.read_resource(uri, principal=READER)
    assert cache.hits == 1


async def test_cache_hit_with_hidden_denials():
    seen: list[Any] = []
    allowing = _strict(hide_denied=True)
    layer, cache = _cached(allowing, seen)
    uri = f"cloudg://assets/{await _token(layer, 'bastion-prod')}"
    await _fill(layer, cache, uri)
    layer.policy = allowing.derive(deny_resources=["cloudg://assets/bastion*"])
    # the token form passes the visibility check, the hit check then refuses
    with pytest.raises(AccessDeniedError):
        await layer.read_resource(uri, principal=READER)
    layer.policy = allowing.derive(deny_resources=["cloudg://assets/res-*"])
    with pytest.raises(NotFoundError):  # hidden before the cache is consulted
        await layer.read_resource(uri, principal=READER)
    assert cache.hits == 1


async def test_principal_denied_by_real_name_never_gets_anothers_entry():
    seen: list[Any] = []
    rule = {
        "name": "no-bastions-for-mallory",
        "match": {"principals": ["mallory"]},
        "deny_resources": ["cloudg://assets/bastion*"],
    }
    layer, cache = _cached(_strict(audit=True, rules=[rule]), seen)
    uri = f"cloudg://assets/{await _token(layer, 'bastion-prod')}"
    await _fill(layer, cache, uri)
    with pytest.raises(AccessDeniedError, match="no-bastions-for-mallory"):
        await layer.read_resource(uri, principal=CALLER)
    assert cache.hits == 1 and seen == ["bastion-prod"]
    assert layer.policy.audit_log[-1]["decision"] == "denied"


async def test_allowed_principals_still_get_hits():
    seen: list[Any] = []
    layer, cache = _cached(_strict(deny_resources=["cloudg://assets/bastion*"]), seen)
    uri = f"cloudg://assets/{await _token(layer, 'web-1')}"
    await _fill(layer, cache, uri)
    for _ in range(3):
        await layer.read_resource(uri, principal=READER)
    await layer.read_resource("cloudg://static/curated-free", principal=READER)
    assert cache.hits == 4 and seen == ["web-1", "static"]


async def test_token_restoring_to_a_new_value_misses_the_old_entry():
    seen: list[Any] = []
    allowing = _strict()
    layer, cache = _cached(allowing, seen)
    token = await _token(layer, "web-1")
    uri = f"cloudg://assets/{token}"
    await _fill(layer, cache, uri)
    allowing.vault.clear()  # the token no longer restores to web-1
    await layer.read_resource(uri, principal=READER)
    assert cache.hits == 1 and cache.misses == 2 and seen == ["web-1", token]


async def test_refused_input_is_not_cached_and_denial_still_wins():
    seen: list[Any] = []
    uri = "cloudg://assets/postgres://u:hunter22@db/x"
    layer, cache = _cached(_strict(audit=True), seen)
    for _ in range(2):
        with pytest.raises(InvalidArgumentsError, match="secrets"):
            await layer.read_resource(uri, principal=READER)
    assert cache.stats()["size"] == 0 and seen == []
    layer.policy = layer.policy.derive(deny_resources=["cloudg://assets/*"])
    with pytest.raises(AccessDeniedError):
        await layer.read_resource(uri, principal=READER)
