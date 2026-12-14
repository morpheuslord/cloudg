"""Small checks on the shape of a parsed scanner report.

The report parsers read JSON that cloudg did not write. A report can be
valid JSON and still hold, where the scanner's schema has a list of
objects, a string, a number or a list of numbers. The parsers used to
call ``.get`` on such values and stopped ``cloudg ingest`` with a
traceback (found by the W9 fuzzer, ``fuzz/fuzz_scanner_reports.py``).
These helpers tell the parsers which values they can walk, so they skip
the rest with a warning, or raise ``ReportParseError`` in strict mode.

Each helper treats a value as malformed only where reading it used to
raise, so every report that parsed before gives the same findings now.
"""

from __future__ import annotations

from typing import Any

#: JSON types a ``for`` loop can walk: a list, or a string or object read
#: character by character or key by key
_ITERABLE = (list, str, dict)


def object_entries(value: Any) -> list[Any] | None:
    """The entries of a value the schema gives as a list of objects.

    A list is returned as it is; each entry still has to be checked. An
    empty string or object holds no entries, so it gives ``[]``, as
    walking it always did. Anything else (a number, ``null``, a non-empty
    string or object, whose characters or keys are no objects) gives
    None: the value is malformed.
    """
    if isinstance(value, list):
        return value
    if isinstance(value, (str, dict)) and not value:
        return []
    return None


def walkable(value: Any) -> bool:
    """Whether a ``for`` loop can walk ``value`` without a TypeError.

    Used where the parser already skips entries it cannot read one by
    one, so only a value that cannot be walked at all (a number, a
    boolean, ``null``) is malformed.
    """
    return isinstance(value, _ITERABLE)


def is_text(value: Any) -> bool:
    """Whether ``value`` is a string, the only JSON type with string methods."""
    return isinstance(value, str)
