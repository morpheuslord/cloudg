"""Fuzz the ``schema_version`` stamp reader (``cloudg.schema.versioning``).

Every JSON file cloudg reads back (findings.json, inventory-map.json and
the rest) goes through ``SchemaVersion.read`` first. A stamp of any shape,
or a file that is not JSON at all, must be read or rejected without an
exception, and stamping then reading must give the original data back.
"""

from __future__ import annotations

import json
import sys

from _harness import check, instrumented, main, text

with instrumented():
    from cloudg.schema.versioning import OUTPUT_SCHEMA, SchemaVersion


def TestOneInput(data: bytes) -> None:  # noqa: N802 - the name atheris expects
    """Read the input as a schema_version stamp and as a stamped document."""
    raw = text(data)

    parsed = SchemaVersion.parse(raw)
    if parsed is not None:
        major, minor = parsed
        check(SchemaVersion.parse(f"{major}.{minor}") == parsed, raw)

    try:
        doc = json.loads(raw)
    except (ValueError, RecursionError):
        return

    read = OUTPUT_SCHEMA.read(doc, source="fuzz")
    if isinstance(doc, dict):
        check(OUTPUT_SCHEMA.key not in read)
        check(OUTPUT_SCHEMA.read(OUTPUT_SCHEMA.stamp(read), source="fuzz") == read)
    else:
        check(read is doc)
        check(OUTPUT_SCHEMA.stamp(doc) is doc)


if __name__ == "__main__":
    main(TestOneInput, sys.argv)
