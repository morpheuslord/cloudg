"""Regenerate the compatibility goldens. Run by hand only.

    python tests/compat/regen.py                 # list snapshots that differ
    python tests/compat/regen.py --write NAME    # rewrite one golden file
    python tests/compat/regen.py --write --all   # rewrite every golden file

A golden file records public behaviour that users depend on. Changing one
means changing that behaviour, which needs the maintainer's sign-off: see
tests/compat/README.md. The tests never call this script.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.compat._harness import golden_path, load_golden, problems, write_golden  # noqa: E402
from tests.compat.snapshots import SNAPSHOTS, build  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("names", nargs="*", help="snapshot names (default: all)")
    parser.add_argument("--write", action="store_true", help="rewrite the golden files")
    parser.add_argument("--all", action="store_true", help="with --write: every snapshot")
    args = parser.parse_args(argv)

    unknown = sorted(set(args.names) - set(SNAPSHOTS))
    if unknown:
        parser.error(f"unknown snapshot(s): {', '.join(unknown)}; known: {', '.join(SNAPSHOTS)}")
    if args.write and not (args.names or args.all):
        parser.error("--write needs snapshot names or --all")
    names = args.names or list(SNAPSHOTS)

    status = 0
    for name in names:
        current = build(name)
        if args.write:
            print(f"wrote {write_golden(name, current).relative_to(ROOT)}")
        else:
            status |= _report(name, current)
    return status


def _report(name: str, current: object) -> int:
    """Print how ``current`` compares with the golden; 1 if it breaks it."""
    if not golden_path(name).exists():
        print(f"{name}: no golden file")
        return 1
    golden = load_golden(name)
    found = problems(SNAPSHOTS[name].mode, golden, current)
    if found:
        print(f"{name}: {len(found)} incompatible change(s)")
        for line in found[:50]:
            print(f"  {line}")
        return 1
    print(f"{name}: {'compatible additions only' if golden != current else 'unchanged'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
