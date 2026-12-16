"""Guards for the hash-pinned scanner requirements in ``deploy/requirements``.

The Docker image and the CI IaC scan install Prowler, Checkov and uv from these
files with ``--require-hashes``. Two things have to stay true for that to be
safe: every pin carries a hash, and no pin sits inside an advisory range that a
fixed release already closes. The advisory data lives here, not on the network,
so the tests stay offline and the reason for each floor is written down.

Sources for the ranges (PyPI JSON ``vulnerabilities`` field):

* soupsieve GHSA-7g44-g9rc-x53w and GHSA-6655-6qjp-jx7x, fixed in 3.0.2;
  GHSA-mmhr-3c5m-f64f, fixed in 4.0.0
  (https://pypi.org/pypi/soupsieve/2.10/json)
* pymongo GHSA-8fvv-fgr5-f8ch, fixed in 4.18.1; GHSA-qx36-8mw2-4r3x,
  GHSA-v4x9-3549-crwv and GHSA-vp6j-j7w5-5xjj, fixed in 4.18.2;
  GHSA-98qm-wvgf-w4cf, fixed in 4.18.3 (https://osv.dev, pymongo 4.15.1)
* asteval GHSA-89v8-rhwq-hf77 and GHSA-9w56-46f6-3qhx, fixed in 1.0.9
  (https://osv.dev, asteval 1.0.6)

Prowler and Checkov pin pymongo (through huaweicloudsdkcore) and asteval
exactly, so the fixed releases come from ``overrides.in``. That only works
while both files are compiled with it and installed with ``--no-deps``; the
last tests below hold both.

The tests also hold the files that steer the tooling in line with the
Dockerfile: the uv pin with the uv image, and the Python hint Dependabot reads
with the base image's Python.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

import pytest
from packaging.specifiers import SpecifierSet
from packaging.version import Version

ROOT = Path(__file__).resolve().parent.parent
REQ_DIR = ROOT / "deploy" / "requirements"
DOCKERFILE = ROOT / "Dockerfile"
TXT_FILES = sorted(REQ_DIR.glob("*.txt"))

_PIN = re.compile(r"^(?P<name>[A-Za-z0-9._-]+)(\[[^\]]+\])?==(?P<version>[^\s;\\]+)(?P<rest>.*)$")

# (package, vulnerable range, advisory ids). A pin inside the range is a regression.
ADVISORIES: tuple[tuple[str, str, str], ...] = (
    ("soupsieve", "<3.0.2", "GHSA-7g44-g9rc-x53w, GHSA-6655-6qjp-jx7x"),
    ("soupsieve", "<4.0.0", "GHSA-mmhr-3c5m-f64f"),
    ("pymongo", "<4.18.1", "GHSA-8fvv-fgr5-f8ch"),
    ("pymongo", "<4.18.2", "GHSA-qx36-8mw2-4r3x, GHSA-v4x9-3549-crwv, GHSA-vp6j-j7w5-5xjj"),
    ("pymongo", "<4.18.3", "GHSA-98qm-wvgf-w4cf"),
    ("asteval", "<1.0.9", "GHSA-89v8-rhwq-hf77, GHSA-9w56-46f6-3qhx"),
)


@dataclass(frozen=True)
class Pin:
    """One requirement block: its name, version, marker text and hash count."""

    name: str
    version: Version
    marker: str
    hashes: int


def _normalise(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _blocks(text: str) -> list[str]:
    """Split a compiled file into one block per requirement, comments dropped."""
    lines = [ln for ln in text.splitlines() if not ln.lstrip().startswith("#")]
    return [b for b in re.split(r"\n(?=\S)", "\n".join(lines)) if b.strip()]


def parse_pins(text: str) -> list[Pin]:
    """Read every ``name==version`` block of a uv-compiled requirements file."""
    pins = []
    for block in _blocks(text):
        match = _PIN.match(block.splitlines()[0].strip())
        if match is None:
            raise ValueError(f"not an exact pin: {block.splitlines()[0]!r}")
        marker = match.group("rest").strip().lstrip(";").rstrip("\\").strip()
        pins.append(
            Pin(
                name=_normalise(match.group("name")),
                version=Version(match.group("version")),
                marker=marker,
                hashes=block.count("--hash=sha256:"),
            )
        )
    return pins


def advisory_hits(pins: list[Pin]) -> list[str]:
    """Each pin that falls in a known, already fixed advisory range."""
    hits = []
    for pin in pins:
        for package, spec, ids in ADVISORIES:
            if pin.name == package and pin.version in SpecifierSet(spec):
                hits.append(f"{pin.name}=={pin.version} ({ids})")
    return sorted(hits)


# ── parser ──


def test_parse_pins_reads_name_version_marker_and_hashes():
    text = (
        "# header\n"
        "Soup_Sieve==2.10 ; python_full_version < '3.11.5' \\\n"
        "    --hash=sha256:" + "a" * 64 + " \\\n"
        "    --hash=sha256:" + "b" * 64 + "\n"
        "    # via beautifulsoup4\n"
    )
    (pin,) = parse_pins(text)
    assert pin == Pin("soup-sieve", Version("2.10"), "python_full_version < '3.11.5'", 2)


def test_parse_pins_rejects_a_loose_requirement():
    with pytest.raises(ValueError):
        parse_pins("soupsieve>=4\n")


# ── advisory ranges ──


@pytest.mark.parametrize("version", ["2.10", "3.0.1", "3.0.2", "3.9"])
def test_advisory_hits_flags_vulnerable_soupsieve(version):
    assert advisory_hits([Pin("soupsieve", Version(version), "", 2)])


@pytest.mark.parametrize("version", ["4.0.0", "4.1.5"])
def test_advisory_hits_passes_fixed_soupsieve(version):
    assert advisory_hits([Pin("soupsieve", Version(version), "", 2)]) == []


@pytest.mark.parametrize(
    ("package", "version", "hits"),
    [
        ("pymongo", "4.15.1", 3),
        ("pymongo", "4.18.1", 2),
        ("pymongo", "4.18.2", 1),
        ("pymongo", "4.18.3", 0),
        ("pymongo", "4.20.3", 0),
        ("asteval", "1.0.6", 1),
        ("asteval", "1.0.8", 1),
        ("asteval", "1.0.9", 0),
        ("asteval", "1.0.10", 0),
    ],
)
def test_advisory_hits_counts_each_open_range(package, version, hits):
    assert len(advisory_hits([Pin(package, Version(version), "", 2)])) == hits


def test_advisory_hits_ignores_other_packages():
    assert advisory_hits([Pin("beautifulsoup4", Version("2.10"), "", 2)]) == []


@pytest.mark.parametrize("path", TXT_FILES, ids=lambda p: p.name)
def test_no_pin_falls_in_a_fixed_advisory_range(path):
    assert advisory_hits(parse_pins(path.read_text())) == []


def test_soupsieve_has_one_unconditional_pin():
    """A 3.11 floor used to add a soupsieve 2.10 branch for Python < 3.11.5."""
    pins = [p for p in parse_pins((REQ_DIR / "checkov.txt").read_text()) if p.name == "soupsieve"]
    assert [p.marker for p in pins] == [""]


# ── hashes ──


@pytest.mark.parametrize("path", TXT_FILES, ids=lambda p: p.name)
def test_every_requirement_carries_a_hash(path):
    pins = parse_pins(path.read_text())
    assert pins
    assert [p.name for p in pins if p.hashes == 0] == []


# ── tool versions in step with the Dockerfile ──


def _dockerfile_image_tag(image: str) -> str:
    match = re.search(rf"^FROM {re.escape(image)}:(\S+?)@sha256:", DOCKERFILE.read_text(), re.M)
    assert match is not None, image
    return match.group(1)


def test_uv_requirement_matches_the_uv_image():
    tag = _dockerfile_image_tag("ghcr.io/astral-sh/uv")
    assert re.search(rf"^uv=={re.escape(tag)}$", (REQ_DIR / "uv.in").read_text(), re.M)
    assert re.search(rf"^uv=={re.escape(tag)} ", (REQ_DIR / "uv.txt").read_text(), re.M)


def test_dependabot_python_hint_matches_the_base_image():
    """Without the hint Dependabot resolves with its newest Python and finds no Prowler 5."""
    base = Version(_dockerfile_image_tag("python").split("-")[0])
    hint = (REQ_DIR / ".python-version").read_text().strip()
    assert hint == f"{base.major}.{base.minor}"


# ── security overrides ──

OVERRIDES = REQ_DIR / "overrides.in"
CI_WORKFLOW = ROOT / ".github" / "workflows" / "cloudg.yml"


def _override_specs() -> dict[str, SpecifierSet]:
    specs = {}
    for line in OVERRIDES.read_text().splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            name, spec = re.match(r"([A-Za-z0-9._-]+)(.*)", line).groups()
            specs[_normalise(name)] = SpecifierSet(spec)
    return specs


def test_overrides_are_not_picked_up_as_a_lock_file():
    """The pin tests glob *.txt; a loose override line there would fail them."""
    assert OVERRIDES.suffix == ".in"
    assert OVERRIDES not in TXT_FILES


def test_every_override_closes_its_advisories():
    specs = _override_specs()
    assert set(specs) == {"pymongo", "asteval"}
    for name, spec in specs.items():
        floor = Version(next(s.version for s in spec if s.operator == ">="))
        assert advisory_hits([Pin(name, floor, "", 2)]) == [], name


@pytest.mark.parametrize("name", ["prowler", "checkov"])
def test_lock_file_is_compiled_with_the_overrides(name):
    header = (REQ_DIR / f"{name}.txt").read_text().splitlines()[1]
    assert "--override deploy/requirements/overrides.in" in header


@pytest.mark.parametrize("name", ["prowler", "checkov"])
def test_regenerate_instructions_pass_the_overrides(name):
    """The command written in the .in file is what the next person will run."""
    assert "--override deploy/requirements/overrides.in" in (REQ_DIR / f"{name}.in").read_text()


def test_locked_versions_satisfy_the_overrides():
    pins = parse_pins((REQ_DIR / "prowler.txt").read_text()) + parse_pins(
        (REQ_DIR / "checkov.txt").read_text()
    )
    for name, spec in _override_specs().items():
        found = [p.version for p in pins if p.name == name]
        assert found, name
        assert all(v in spec for v in found), (name, found)


@pytest.mark.parametrize("name", ["prowler", "checkov"])
def test_dockerfile_installs_the_lock_file_without_resolving(name):
    """Resolving again would trip over the scanner's own exact pin."""
    line = next(
        ln
        for ln in DOCKERFILE.read_text().splitlines()
        if f"/tmp/requirements/{name}.txt" in ln and "install" in ln
    )
    assert "--no-deps" in line and "--require-hashes" in line


def test_ci_installs_checkov_without_resolving():
    line = next(
        ln
        for ln in CI_WORKFLOW.read_text().splitlines()
        if "requirements/checkov.txt" in ln and "install" in ln
    )
    assert "--no-deps" in line and "--require-hashes" in line
