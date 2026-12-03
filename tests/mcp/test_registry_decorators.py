"""The Registry decorators (tool, prompt, resource, resource_template).

Plugin authors call these with keyword options, so every option has to land
on the spec, misspelt options have to fail loudly, and the positional
``name`` has to keep working.
"""

from __future__ import annotations

import pytest

from cloudg.mcp import core
from cloudg.mcp.core import (
    Capability,
    ContentAnnotations,
    Icon,
    PromptArgument,
    PromptOptions,
    Registry,
    ResourceOptions,
    Sensitivity,
    ToolOptions,
)


def _handler(ctx):
    """Docstring used as the description."""
    return {}


def _full_tool_options() -> dict:
    """Every tool option set to something other than its default."""
    return {
        "title": "Nice title",
        "description": "Explicit description",
        "category": "custom",
        "tags": ["a", "b", "a"],
        "sensitivity": Sensitivity.RESTRICTED,
        "capabilities": [Capability.CLOUD_ACCESS, Capability.EXEC],
        "read_only": False,
        "destructive": True,
        "idempotent": False,
        "open_world": True,
        "output_schema": {"type": "object"},
        "transform_hints": {"budget": 10},
        "timeout_seconds": 2.5,
        "icons": [Icon(src="https://example.test/i.png")],
    }


# -- tool ------------------------------------------------------------------


def test_tool_every_option_reaches_the_spec():
    reg = Registry()
    opts = _full_tool_options()
    reg.tool("my_tool", **opts)(_handler)
    spec = reg.tools["my_tool"]
    assert spec.title == "Nice title"
    assert spec.description == "Explicit description"
    assert spec.category == "custom"
    assert spec.tags == {"a", "b"}
    assert spec.sensitivity is Sensitivity.RESTRICTED
    assert spec.capabilities == {Capability.CLOUD_ACCESS, Capability.EXEC}
    ann = spec.annotations
    assert (ann.title, ann.read_only, ann.destructive, ann.idempotent, ann.open_world) == (
        "Nice title",
        False,
        True,
        False,
        True,
    )
    assert spec.output_schema == {"type": "object"}
    assert spec.transform_hints == {"budget": 10}
    assert spec.timeout_seconds == 2.5
    assert spec.icons == opts["icons"]


def test_tool_defaults_match_the_old_signature():
    reg = Registry()
    reg.tool()(_handler)
    spec = reg.tools["_handler"]
    assert spec.title is None
    assert spec.description == "Docstring used as the description."
    assert spec.category == "general"
    assert spec.tags == set()
    assert spec.sensitivity is Sensitivity.CONFIDENTIAL
    assert spec.capabilities == {Capability.READ_STATE}
    assert spec.output_schema is None
    assert spec.transform_hints == {}
    assert spec.timeout_seconds is None
    assert spec.icons is None
    # Unset hints are derived from the capabilities, as before
    assert spec.annotations.read_only is True
    assert spec.annotations.idempotent is True
    assert spec.annotations.open_world is False


@pytest.mark.parametrize(
    "call",
    [
        lambda reg: reg.tool("named"),
        lambda reg: reg.tool(name="named"),
        lambda reg: reg.tool("named", category="x"),
    ],
)
def test_tool_name_positional_or_keyword(call):
    reg = Registry()
    call(reg)(_handler)
    assert list(reg.tools) == ["named"]


def test_tool_decorator_returns_the_function_unchanged():
    reg = Registry()
    assert reg.tool()(_handler) is _handler


def test_tool_unknown_option_raises_type_error_and_registers_nothing():
    reg = Registry()
    with pytest.raises(TypeError, match="readonly"):
        reg.tool(readonly=True)
    assert len(reg) == 0


def test_tool_lists_every_unknown_option():
    with pytest.raises(TypeError, match="bogus, nope"):
        Registry().tool(nope=1, bogus=2, title="ok")


def test_tool_extra_positional_still_rejected():
    with pytest.raises(TypeError):
        Registry().tool("a", "b")


def test_tool_name_given_twice_rejected():
    with pytest.raises(TypeError):
        Registry().tool("a", **{"name": "b"})


def test_tool_non_string_keyword_rejected():
    with pytest.raises(TypeError):
        Registry().tool(**{1: 2})


def test_tool_transform_hints_copied_not_shared():
    reg = Registry()
    hints = {"budget": 1}
    reg.tool(transform_hints=hints)(_handler)
    hints["budget"] = 99
    assert reg.tools["_handler"].transform_hints == {"budget": 1}


def test_one_decorator_reused_gives_independent_specs():
    reg = Registry()
    deco = reg.tool(category="shared")

    def first(ctx):
        """First."""

    def second(ctx):
        """Second."""

    deco(first)
    deco(second)
    a, b = reg.tools["first"], reg.tools["second"]
    assert a.category == b.category == "shared"
    assert a.annotations is not b.annotations
    assert a.tags is not b.tags


def test_tool_generator_tags_and_capabilities_accepted():
    reg = Registry()
    reg.tool(tags=(t for t in ["x", "y"]), capabilities=iter([Capability.WRITE_FS]))(_handler)
    spec = reg.tools["_handler"]
    assert spec.tags == {"x", "y"}
    assert spec.capabilities == {Capability.WRITE_FS}
    assert spec.annotations.read_only is False


def test_tool_invalid_name_still_raises_value_error():
    with pytest.raises(ValueError, match="Invalid tool name"):
        Registry().tool("has spaces")(_handler)


def test_tool_duplicate_name_still_raises_value_error():
    reg = Registry()
    reg.tool("dup")(_handler)
    with pytest.raises(ValueError, match="Duplicate"):
        reg.tool("dup")(_handler)


def test_tool_none_options_fall_back_like_before():
    reg = Registry()
    reg.tool(description=None, transform_hints=None)(_handler)
    spec = reg.tools["_handler"]
    assert spec.description == "Docstring used as the description."
    assert spec.transform_hints == {}


# -- prompt ----------------------------------------------------------------


def test_prompt_every_option_reaches_the_spec():
    reg = Registry()
    args = [PromptArgument(name="asset", required=True)]
    icons = [Icon(src="https://example.test/p.png")]
    reg.prompt(
        "my_prompt",
        title="P",
        description="Prompt description",
        arguments=args,
        category="cat",
        tags={"t"},
        sensitivity=Sensitivity.PUBLIC,
        icons=icons,
    )(_handler)
    spec = reg.prompts["my_prompt"]
    assert spec.title == "P"
    assert spec.description == "Prompt description"
    assert spec.arguments == args
    assert spec.arguments is not args
    assert spec.category == "cat"
    assert spec.tags == {"t"}
    assert spec.sensitivity is Sensitivity.PUBLIC
    assert spec.icons == icons


def test_prompt_defaults():
    reg = Registry()
    reg.prompt()(_handler)
    spec = reg.prompts["_handler"]
    assert spec.arguments == []
    assert spec.sensitivity is Sensitivity.INTERNAL
    assert spec.category == "general"
    assert spec.description == "Docstring used as the description."


def test_prompt_name_positional_or_keyword():
    reg = Registry()
    reg.prompt("p1")(_handler)
    reg.prompt(name="p2")(_handler)
    assert set(reg.prompts) == {"p1", "p2"}


@pytest.mark.parametrize("bad", ["capabilities", "read_only", "mime_type", "argument"])
def test_prompt_rejects_options_it_never_had(bad):
    with pytest.raises(TypeError, match=bad):
        Registry().prompt(**{bad: None})


def test_prompt_extra_positional_rejected():
    with pytest.raises(TypeError):
        Registry().prompt("a", "b")


# -- resources -------------------------------------------------------------


def test_resource_every_option_reaches_the_spec():
    reg = Registry()
    ann = ContentAnnotations(priority=0.5)
    reg.resource(
        "cloudg://x",
        name="x_res",
        title="X",
        description="Res",
        mime_type="text/plain",
        category="c",
        tags=["t"],
        sensitivity=Sensitivity.PUBLIC,
        annotations=ann,
        capabilities=[Capability.READ_FS],
        icons=None,
    )(_handler)
    spec = reg.resources["cloudg://x"]
    assert (spec.name, spec.title, spec.description, spec.mime_type) == (
        "x_res",
        "X",
        "Res",
        "text/plain",
    )
    assert spec.category == "c"
    assert spec.tags == {"t"}
    assert spec.sensitivity is Sensitivity.PUBLIC
    assert spec.annotations is ann
    assert spec.capabilities == {Capability.READ_FS}


def test_resource_template_completions_and_defaults():
    reg = Registry()

    def complete(ctx, partial):
        return []

    reg.resource_template("cloudg://a/{ref}", completions={"ref": complete})(_handler)
    spec = reg.templates["cloudg://a/{ref}"]
    assert spec.completions == {"ref": complete}
    assert spec.name == "_handler"
    assert spec.mime_type == "application/json"
    assert spec.sensitivity is Sensitivity.CONFIDENTIAL


@pytest.mark.parametrize(
    "call",
    [
        lambda reg: reg.resource("cloudg://x", mimetype="a"),
        lambda reg: reg.resource_template("cloudg://x/{a}", read_only=True),
    ],
)
def test_resource_unknown_option_raises_type_error(call):
    with pytest.raises(TypeError, match="Unexpected resource option"):
        call(Registry())


# -- typing and runtime tables agree ---------------------------------------


@pytest.mark.parametrize(
    "typed, table",
    [
        (ToolOptions, core._TOOL_OPTIONS),
        (PromptOptions, core._PROMPT_OPTIONS),
        (ResourceOptions, core._RESOURCE_OPTIONS),
    ],
)
def test_typed_options_match_runtime_defaults(typed, table):
    # A key in one and not the other would mean type checkers and the
    # decorator disagree about what is allowed
    assert typed.__optional_keys__ == frozenset(table)
    assert typed.__required_keys__ == frozenset()
