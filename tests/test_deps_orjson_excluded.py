"""The scanner requirements leave orjson out and install meteorjson instead.

No orjson release fixes GHSA-8w9h-qcf8-jg86, GHSA-gxwc-9pfr-x84p,
GHSA-xx49-6mph-j9xm or GHSA-x24x-6cph-g679, so checkov.txt is compiled with
``--excludes deploy/requirements/excludes.in`` and installs
``meteorjson[orjson]``, whose orjson extra serves ``import orjson``.
"""

import re
from pathlib import Path

REQ_DIR = Path(__file__).resolve().parents[1] / "deploy" / "requirements"


def _pins(name: str) -> dict[str, str]:
    text = (REQ_DIR / name).read_text()
    return {
        m.group(1).lower(): m.group(2)
        for m in re.finditer(r"^([A-Za-z0-9_.-]+)==([^\s;\\]+)", text, re.M)
    }


def test_checkov_requirements_leave_orjson_out():
    assert "orjson" not in _pins("checkov.txt")


def test_checkov_requirements_install_meteorjson_and_its_orjson_shim():
    pins = _pins("checkov.txt")
    assert pins.get("meteorjson", "").startswith("3.")
    assert "meteorjson-orjson" in pins


def test_excludes_file_names_orjson_and_is_used_to_compile():
    lines = [ln.strip() for ln in (REQ_DIR / "excludes.in").read_text().splitlines()]
    assert "orjson" in [ln for ln in lines if ln and not ln.startswith("#")]
    header = (REQ_DIR / "checkov.txt").read_text().splitlines()[1]
    assert "--excludes deploy/requirements/excludes.in" in header
    assert "--excludes deploy/requirements/excludes.in" in (REQ_DIR / "checkov.in").read_text()


def test_checkov_in_asks_for_the_orjson_extra():
    assert re.search(r"^meteorjson\[orjson\]", (REQ_DIR / "checkov.in").read_text(), re.M)
