"""No workflow leaves the job's GitHub token in the checkout.

``actions/checkout`` writes the token into ``.git/config`` unless told not
to, where every later step of the job (and anything that uploads the
workspace) can read it. None of cloudg's jobs pushes, so each checkout sets
``persist-credentials: false``. zizmor reports a checkout without it as
``artipacked``: https://docs.zizmor.sh/audits/#artipacked

Files are read only; nothing here touches the network.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))


def _checkouts(doc: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    """(job, step) for every actions/checkout step of a workflow."""
    return [
        (name, step)
        for name, job in sorted(doc.get("jobs", {}).items())
        for step in job.get("steps", [])
        if str(step.get("uses", "")).startswith("actions/checkout@")
    ]


def _persists(step: dict[str, Any]) -> bool:
    """Whether a checkout step leaves the token in .git/config (the default)."""
    return (step.get("with") or {}).get("persist-credentials", True) is not False


def test_there_are_checkouts_to_check():
    assert sum(len(_checkouts(yaml.safe_load(p.read_text()))) for p in WORKFLOWS) >= 10


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda p: p.name)
def test_no_checkout_persists_the_token(path):
    persisting = [
        job for job, step in _checkouts(yaml.safe_load(path.read_text())) if _persists(step)
    ]
    assert persisting == []


@pytest.mark.parametrize(
    ("step", "expected"),
    [
        ({"uses": "actions/checkout@x"}, True),
        ({"uses": "actions/checkout@x", "with": {"fetch-depth": 0}}, True),
        ({"uses": "actions/checkout@x", "with": {"persist-credentials": True}}, True),
        ({"uses": "actions/checkout@x", "with": {"persist-credentials": False}}, False),
    ],
)
def test_the_check_reads_the_default_as_persisting(step, expected):
    assert _persists(step) is expected


def test_pages_build_still_fetches_full_history():
    # The source links need the tags, so the depth setting stays beside the new one
    doc = yaml.safe_load((ROOT / ".github" / "workflows" / "pages.yml").read_text())
    [(_, step)] = _checkouts(doc)
    assert step["with"] == {"fetch-depth": 0, "persist-credentials": False}
