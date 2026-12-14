"""The release number is written in several places and they must agree.

``pyproject.toml`` is where the build reads the version, ``cloudg.__version__``
is what ``cloudg --version``, the banner and SARIF output report, ``uv.lock``
records cloudg's own entry, and the README and quickstart tell people which
image tag and action tag to pin. The install, Docker, CI, proxy and
data-handling guides, the PyPI description and the documentation index carry
the same tags plus pip pins, a CI cache key and sample ``--version`` output.
A release that bumps one and forgets another ships a guide that pulls the old
image or a SARIF file that names the wrong tool version, so these tests compare
every copy against ``pyproject.toml``.

Lines that name an older release on purpose ("images from 0.8.0 on are
signed", the advisories page) are history, not the current release, and the
patterns below do not match them.

The installed-metadata check only runs when the editable install points at
this checkout: a test run from another worktree, or against a wheel, says
nothing about this file tree.
"""

from __future__ import annotations

import importlib.metadata
import json
import re
import tomllib
from pathlib import Path
from urllib.parse import unquote, urlparse

import pytest

import cloudg

ROOT = Path(__file__).resolve().parent.parent

IMAGE_TAG = re.compile(r"ghcr\.io/morpheuslord/cloudg:(\d+\.\d+\.\d+)")
ACTION_TAG = re.compile(r"morpheuslord/cloudg@v(\d+\.\d+\.\d+)")
# pip pins such as cloudg==1.0.0 or cloudg[aws]==1.0.0
PIP_PIN = re.compile(r"\bcloudg(?:\[[a-z,]+\])?==(\d+\.\d+\.\d+)")
# a CI cache key that embeds the version, so a bump starts a fresh cache
CACHE_KEY = re.compile(r"key: cloudg-(\d+\.\d+\.\d+)")
# sample output of ``cloudg --version``
VERSION_OUTPUT = re.compile(r"^cloudg, version (\d+\.\d+\.\d+)$", re.MULTILINE)
# a local image built on top of the release image
DERIVED_IMAGE = re.compile(r"\bcloudg-corp:(\d+\.\d+\.\d+)")

# Documents beyond the README and quickstart that name the current release.
CURRENT_RELEASE_DOCS = [
    "site/content/guides/ci-automation.md",
    "site/content/guides/installation.md",
    "site/content/guides/docker.md",
    "site/content/guides/corporate-networks.md",
    "site/content/guides/data-handling.md",
    "docs/PYPI.md",
    "docs/DOCUMENTATION.md",
]


def _read(relative: str) -> str:
    return (ROOT / relative).read_text(encoding="utf-8")


def _pyproject_version() -> str:
    return tomllib.loads(_read("pyproject.toml"))["project"]["version"]


def _lock_version() -> str:
    """cloudg's own version in uv.lock, the package whose source is ``.``."""
    for package in tomllib.loads(_read("uv.lock"))["package"]:
        if package["name"] == "cloudg":
            return package["version"]
    raise AssertionError("uv.lock has no cloudg package entry")


def _tags(text: str) -> set[str]:
    """Every release number named by an image tag or an action tag."""
    return set(IMAGE_TAG.findall(text)) | set(ACTION_TAG.findall(text))


def _mentions(text: str) -> set[str]:
    """Every release number a document names as the one to install or pin."""
    found = _tags(text)
    for pattern in (PIP_PIN, CACHE_KEY, VERSION_OUTPUT, DERIVED_IMAGE):
        found |= set(pattern.findall(text))
    return found


def _editable_root() -> Path | None:
    """The checkout the installed cloudg was installed from in editable mode,
    or None when it is not installed, or installed some other way."""
    try:
        raw = importlib.metadata.distribution("cloudg").read_text("direct_url.json")
    except importlib.metadata.PackageNotFoundError:
        return None
    if not raw:
        return None
    info = json.loads(raw)
    if not info.get("dir_info", {}).get("editable"):
        return None
    url = urlparse(info.get("url", ""))
    if url.scheme != "file":
        return None
    return Path(unquote(url.path)).resolve()


# ── the version itself ───────────────────────────────────────────────


def test_dunder_version_matches_pyproject() -> None:
    assert cloudg.__version__ == _pyproject_version()


def test_version_is_plain_semver() -> None:
    assert re.fullmatch(r"\d+\.\d+\.\d+", cloudg.__version__)


def test_lock_records_the_same_version() -> None:
    assert _lock_version() == cloudg.__version__


def test_installed_metadata_matches_when_editable_here() -> None:
    root = _editable_root()
    if root != ROOT.resolve():
        pytest.skip("cloudg is not installed in editable mode from this checkout")
    installed = importlib.metadata.version("cloudg")
    if installed != _pyproject_version():
        # dist-info is written at install time; a bump needs a reinstall to show up.
        pytest.skip(f"installed metadata {installed} is stale; reinstall with pip install -e .")
    assert installed == cloudg.__version__


# ── documents that name the current release ──────────────────────────


@pytest.mark.parametrize("relative", ["README.md", "site/content/guides/quickstart.md"])
def test_document_tags_name_the_current_release(relative: str) -> None:
    tags = _tags(_read(relative))
    assert tags, f"{relative} names no image or action tag"
    assert tags == {cloudg.__version__}


def test_readme_action_example_pins_the_current_release() -> None:
    assert f"morpheuslord/cloudg@v{cloudg.__version__}" in _read("README.md")


def test_action_version_input_names_the_current_release() -> None:
    assert f"PyPI ({cloudg.__version__})" in _read("action.yml")


def test_security_policy_supports_the_current_line() -> None:
    major, minor, _ = cloudg.__version__.split(".")
    assert re.search(rf"^\| {major}\.{minor}\.x \| yes \|$", _read("SECURITY.md"), re.MULTILINE)


@pytest.mark.parametrize("relative", CURRENT_RELEASE_DOCS)
def test_guides_name_only_the_current_release(relative: str) -> None:
    mentions = _mentions(_read(relative))
    assert mentions, f"{relative} names no release to install or pin"
    assert mentions == {cloudg.__version__}


def test_ci_guide_pins_installs_and_cache_to_the_current_release() -> None:
    text = _read("site/content/guides/ci-automation.md")
    assert set(PIP_PIN.findall(text)) == {cloudg.__version__}
    assert CACHE_KEY.findall(text) == [cloudg.__version__]
    v = cloudg.__version__
    assert f"`@v{v}` installs cloudg {v} from the action's own checkout" in text


def test_ci_guide_last_changed_links_the_current_release() -> None:
    v = cloudg.__version__
    assert f"**Last changed** [v{v}](../changelog.md#{v})" in _read(
        "site/content/guides/ci-automation.md"
    )


def test_version_output_samples_name_the_current_release() -> None:
    for relative in ("site/content/guides/installation.md", "site/content/guides/docker.md"):
        assert VERSION_OUTPUT.findall(_read(relative)) == [cloudg.__version__], relative


def test_install_script_example_names_the_current_release() -> None:
    text = _read("action/install.sh")
    assert f"is not a release number such as {cloudg.__version__}" in text


def test_changelog_has_an_entry_for_the_current_release() -> None:
    heading = re.compile(rf"^## {re.escape(cloudg.__version__)} \(", re.MULTILINE)
    assert heading.search(_read("CHANGELOG.md"))


# ── the checks catch a mismatch ──────────────────────────────────────


def test_tags_find_both_kinds() -> None:
    text = "docker pull ghcr.io/morpheuslord/cloudg:9.9.9\n- uses: morpheuslord/cloudg@v1.2.3\n"
    assert _tags(text) == {"9.9.9", "1.2.3"}


def test_a_stale_tag_is_a_mismatch() -> None:
    text = f"ghcr.io/morpheuslord/cloudg:{cloudg.__version__}\nghcr.io/morpheuslord/cloudg:0.0.1\n"
    assert _tags(text) != {cloudg.__version__}


def test_tags_ignore_other_images_and_actions() -> None:
    text = "ghcr.io/other/cloudg:1.0.0\n- uses: actions/checkout@v7\nmorpheuslord/cloudg@main\n"
    assert _tags(text) == set()


def test_mentions_find_pins_cache_keys_and_version_output() -> None:
    text = (
        'pip install "cloudg[aws]==2.0.0"\n'
        'pip install "cloudg==2.0.1"\n'
        "    key: cloudg-2.0.2\n"
        "cloudg, version 2.0.3\n"
        "docker build -t cloudg-corp:2.0.4 .\n"
    )
    assert _mentions(text) == {"2.0.0", "2.0.1", "2.0.2", "2.0.3", "2.0.4"}


def test_mentions_ignore_history_and_other_packages() -> None:
    text = (
        "Images from 0.8.0 on are signed with cosign.\n"
        'pip install "mycloudg==3.0.0" "cloudg-extras==3.0.1"\n'
        "  cloudg, version 3.0.2 was the last one\n"
    )
    assert _mentions(text) == set()


def test_editable_root_is_none_for_a_non_editable_install(monkeypatch: pytest.MonkeyPatch) -> None:
    class _Dist:
        def read_text(self, name: str) -> str:
            return json.dumps({"url": "https://example.invalid/cloudg.whl", "archive_info": {}})

    monkeypatch.setattr(importlib.metadata, "distribution", lambda name: _Dist())
    assert _editable_root() is None


def test_editable_root_reads_a_file_url(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    class _Dist:
        def read_text(self, name: str) -> str:
            return json.dumps({"url": tmp_path.as_uri(), "dir_info": {"editable": True}})

    monkeypatch.setattr(importlib.metadata, "distribution", lambda name: _Dist())
    assert _editable_root() == tmp_path.resolve()
