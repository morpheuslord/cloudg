"""Shared plumbing for the atheris fuzz harnesses in this directory.

Each ``fuzz_*.py`` file is a standalone libFuzzer-style harness::

    pip install --require-hashes -r fuzz/requirements.txt
    python fuzz/fuzz_ports.py -max_total_time=60 fuzz/corpus/ports

Atheris is imported here behind a guard, so every harness module (and its
``TestOneInput``) also imports and runs without it. The regression tests in
``tests/test_w9_fuzz_harnesses.py`` rely on that to replay the seed corpus
through each harness on every CI run.
"""

from __future__ import annotations

import contextlib
import logging
import sys
from collections.abc import Callable, Iterator

try:
    import atheris
except ImportError:  # atheris is only installed by the fuzz workflow
    atheris = None

#: Whether a real fuzzing run is possible in this interpreter
HAVE_ATHERIS = atheris is not None


@contextlib.contextmanager
def instrumented() -> Iterator[None]:
    """Instrument the cloudg modules imported inside the block for coverage.

    A plain no-op without atheris, so the imports still happen.
    """
    if atheris is None:
        yield
        return
    with atheris.instrument_imports(include=["cloudg"]):
        yield


def text(data: bytes) -> str:
    """The fuzz input as text, the way a report file read with errors replaced would be."""
    return data.decode("utf-8", errors="replace")


def split(data: bytes, parts: int) -> list[bytes]:
    """Cut the input into ``parts`` pieces at NUL bytes (missing pieces are empty)."""
    pieces = data.split(b"\x00", parts - 1)
    return pieces + [b""] * (parts - len(pieces))


def main(test_one_input: Callable[[bytes], None], argv: list[str] | None = None) -> None:
    """Run ``test_one_input`` under libFuzzer with the command line's options."""
    if atheris is None:
        raise SystemExit(
            "atheris is not installed; install it with "
            "'pip install --require-hashes -r fuzz/requirements.txt'"
        )
    # Malformed input is logged as a warning on purpose (an unreadable report,
    # an unknown schema_version); millions of those would drown the fuzzer's
    # own output. Only a real fuzzing run turns logging off, never an import.
    logging.disable(logging.CRITICAL)
    atheris.Setup(sys.argv if argv is None else argv, test_one_input)
    atheris.Fuzz()
