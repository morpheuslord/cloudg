"""Fuzz the spreadsheet-safe cell escaping of findings.csv.

Finding titles, resource ids and remediation text come from cloud APIs and
scanner reports, so any of them can hold a formula (CSV injection). Every
cell ``CSVExporter._cell`` writes must survive a CSV round trip unchanged
and must never start with a character a spreadsheet runs as a formula.
"""

from __future__ import annotations

import csv
import io
import sys

from _harness import check, instrumented, main, split, text

with instrumented():
    from cloudg.renderers.csv_export import _FORMULA_PREFIXES, CSVExporter


def TestOneInput(data: bytes) -> None:  # noqa: N802 - the name atheris expects
    """Escape three cells cut from the input and check the CSV round trip."""
    first, second, third = (text(p) for p in split(data, 3))
    values = [first, [second, third], None, len(data)]
    cells = [CSVExporter._cell(value) for value in values]

    for cell in cells:
        check(isinstance(cell, str))
        check(not cell.startswith(_FORMULA_PREFIXES), cell)

    buffer = io.StringIO(newline="")
    csv.writer(buffer, quoting=csv.QUOTE_MINIMAL).writerow(cells)
    buffer.seek(0)
    check(next(csv.reader(buffer)) == cells)


if __name__ == "__main__":
    main(TestOneInput, sys.argv)
