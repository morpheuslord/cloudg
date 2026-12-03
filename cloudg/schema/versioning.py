"""The ``schema_version`` stamp on the JSON files cloudg writes.

Every JSON object cloudg writes for other programs to read (findings.json,
inventory-map.json and its companions, asset-map.json, compliance-map.json,
rag_metadata_index.json, ``cloudg deps --json`` and ``cloudg gate --json``)
starts with ``"schema_version": "<major>.<minor>"``. Files that are a bare
JSON list (raw-findings.json) or follow someone else's format (SARIF,
Terraform JSON, Cytoscape) are left as they are.

All of these files are built from the same models (CloudAsset, Finding,
NetworkEdge), so they share one version number. A new field or enum value
bumps the minor version; removing or renaming a field, or changing its
type or meaning, bumps the major one.

Readers accept files with or without the stamp, read a newer minor version
as is, and log a warning for a major version they do not know.
"""

from __future__ import annotations

import logging
import re
from typing import Any

logger = logging.getLogger(__name__)

SCHEMA_VERSION = "1.0"
SCHEMA_VERSION_KEY = "schema_version"

# ASCII digits only, a sane length, and nothing after them (not even a newline)
_VERSION_RE = re.compile(r"([0-9]{1,6})\.([0-9]{1,6})")


class SchemaVersion:
    """Writes and checks the version stamp of one family of JSON files."""

    def __init__(self, version: str = SCHEMA_VERSION, key: str = SCHEMA_VERSION_KEY) -> None:
        parsed = self.parse(version)
        if parsed is None:
            raise ValueError(f"schema version must look like '1.0', got {version!r}")
        self.version = version
        self.key = key
        self.major = parsed[0]

    @staticmethod
    def parse(value: Any) -> tuple[int, int] | None:
        """``(major, minor)`` of a ``"1.2"`` string, or None for anything else."""
        match = _VERSION_RE.fullmatch(value) if isinstance(value, str) else None
        return (int(match.group(1)), int(match.group(2))) if match else None

    def stamp(self, data: Any) -> Any:
        """``data`` with the version as its first key; anything but a dict is returned as is."""
        if not isinstance(data, dict):
            return data
        rest = {k: v for k, v in data.items() if k != self.key}
        return {self.key: self.version, **rest}

    def read(self, data: Any, source: Any = "input") -> Any:
        """Check the stamp of a file just loaded and return ``data`` without it.

        A missing stamp (a file written before the stamp existed) and a
        newer minor version are read silently. An unknown major version,
        or a value that is not a version at all, is logged as a warning and
        the file is still read as well as it can be.
        """
        if not isinstance(data, dict) or self.key not in data:
            return data
        found = data[self.key]
        parsed = self.parse(found)
        if parsed is None or parsed[0] != self.major:
            logger.warning(
                "%s has schema_version %s, but this cloudg reads %d.x; "
                "fields may be missing or read wrongly",
                source,
                repr(found)[:40],
                self.major,
            )
        return {k: v for k, v in data.items() if k != self.key}


#: The stamp every cloudg JSON output file carries
OUTPUT_SCHEMA = SchemaVersion()
