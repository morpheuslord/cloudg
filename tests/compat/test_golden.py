"""Check cloudg's public behaviour against the compatibility goldens.

Each golden file under ``tests/compat/golden/`` records one part of the
public surface as it was at the 1.0.0 base commit (143562c). A failure here
means a change removed or altered something users depend on. Fix the code,
not the golden: regenerating needs the maintainer's sign-off (see
``tests/compat/README.md``). These tests only read the goldens; they never
write them.
"""

from __future__ import annotations

import pytest

from tests.compat._harness import GOLDEN_DIR, load_golden, problems
from tests.compat.snapshots import SNAPSHOTS, build


@pytest.mark.parametrize("name", sorted(SNAPSHOTS))
def test_snapshot_is_backwards_compatible(name: str) -> None:
    snapshot = SNAPSHOTS[name]
    golden = load_golden(name)
    found = problems(snapshot.mode, golden, build(name))
    assert not found, (
        f"{name} ({snapshot.about}, {snapshot.mode} mode) changed public behaviour:\n  "
        + "\n  ".join(found[:40])
        + "\nSee tests/compat/README.md; do not regenerate without maintainer sign-off."
    )


def test_every_golden_file_has_a_snapshot() -> None:
    on_disk = {p.stem for p in GOLDEN_DIR.glob("*.json")}
    assert on_disk == set(SNAPSHOTS)


def test_snapshot_modes_are_known() -> None:
    assert {s.mode for s in SNAPSHOTS.values()} <= {"exact", "compatible"}


def test_enums_are_pinned_exactly() -> None:
    # New EdgeType / AssetType members are forbidden; the enum snapshot must
    # never be relaxed to superset mode.
    assert SNAPSHOTS["schema_enums"].mode == "exact"
    golden = load_golden("schema_enums")
    assert "EdgeType" in golden and "AssetType" in golden
