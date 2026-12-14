"""Supply-chain rules for CI, the action, the image and the installers.

These pin down what OpenSSF Scorecard checks (Pinned-Dependencies,
Token-Permissions, Dangerous-Workflow, Code-Review) so a later edit cannot
quietly undo it:

* every ``uses:`` is a local path or a full 40-character commit SHA;
* every pip / uv install is hash-checked, a local wheel, or the local
  project with ``--no-deps`` (Scorecard's ``isUnpinnedPipInstall`` in
  checks/raw/shell_download_validate.go, github.com/ossf/scorecard);
* no installer is piped from the network into a shell, and every file the
  installers download and run is pinned to a version and a SHA-256;
* workflows start from read-only token permissions and never interpolate
  event data into a shell.

All checks read files only; nothing here touches the network.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
ACTION = ROOT / "action.yml"
DOCKERFILE = ROOT / "Dockerfile"
INSTALL_SH = ROOT / "install.sh"
INSTALL_BAT = ROOT / "install.bat"
REQUIREMENTS = sorted((ROOT / "deploy" / "requirements").glob("*.txt")) + [
    ROOT / "fuzz" / "requirements.txt"
]

_SHA_PIN = re.compile(r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$")
_PIP_INSTALL = re.compile(r"\b(?:uv\s+pip|pip3?|-m\s+pip)\s+install\b(?P<args>[^\n&|;]*)")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


def _load(path: Path) -> dict[str, Any]:
    return yaml.safe_load(path.read_text())


def _steps(doc: dict[str, Any]) -> list[dict[str, Any]]:
    """Every step of a workflow's jobs, or of a composite action."""
    if "runs" in doc:
        return list(doc["runs"].get("steps", []))
    return [step for job in doc.get("jobs", {}).values() for step in job.get("steps", [])]


def _run_scripts() -> list[tuple[str, str]]:
    """(file, script) for every ``run:`` in the workflows and the action."""
    scripts = []
    for path in [*WORKFLOWS, ACTION]:
        for step in _steps(_load(path)):
            if "run" in step:
                scripts.append((path.name, step["run"]))
    return scripts


def _dockerfile_runs() -> list[str]:
    """Each Dockerfile RUN instruction with its continuation lines joined."""
    text = DOCKERFILE.read_text().replace("\\\n", " ")
    return [line[4:] for line in text.splitlines() if line.startswith("RUN ")]


def _pip_install_pinned(args: str) -> bool:
    """Whether one pip / uv pip install's arguments are pinned the way Scorecard accepts."""
    words = args.split()
    if "--require-hashes" in words:
        return True
    # Absolute paths are option values here (--python /path/to/python)
    packages = [w for w in words if not w.startswith(("-", "/"))]
    if packages and all(w.endswith(".whl") for w in packages):
        return True
    return "--no-deps" in words and packages == ["."]


# ── The pinning rule itself ──


@pytest.mark.parametrize(
    "args",
    [
        " --require-hashes -r reqs.txt",
        " --no-cache-dir --require-hashes -r /tmp/r.txt",
        " --python /tmp/smoke/bin/python dist/cloudg-*.whl",
        " --system --no-cache --no-deps .",
    ],
)
def test_pinned_install_forms(args):
    assert _pip_install_pinned(args)


@pytest.mark.parametrize(
    "args",
    [
        ' --system "checkov==3.4.14"',
        " prowler",
        " -e .",
        " --no-cache-dir .",
        " pkg.whl other-pkg",
    ],
)
def test_unpinned_install_forms(args):
    assert not _pip_install_pinned(args)


# ── Actions pinned by SHA ──


def test_every_action_is_pinned_by_commit_sha():
    unpinned = []
    for path in [*WORKFLOWS, ACTION]:
        for step in _steps(_load(path)):
            ref = step.get("uses")
            if ref is None or ref.startswith("./"):
                continue
            if not _SHA_PIN.match(ref):
                unpinned.append(f"{path.name}: {ref}")
    assert unpinned == []


def test_sha_pins_carry_a_version_comment():
    for path in [*WORKFLOWS, ACTION]:
        for line in path.read_text().splitlines():
            if re.search(r"uses: [\w.-]+/[\w./-]+@[0-9a-f]{40}", line):
                assert re.search(r"# v\d", line), f"{path.name}: {line.strip()}"


# ── pip / uv installs ──


def test_workflow_and_action_installs_are_pinned():
    bad = [
        f"{name}: {m.group(0).strip()}"
        for name, script in _run_scripts()
        for m in _PIP_INSTALL.finditer(script)
        if not _pip_install_pinned(m.group("args"))
    ]
    assert bad == []


def test_workflow_uv_sync_uses_the_lock():
    for name, script in _run_scripts():
        for line in script.splitlines():
            if re.search(r"\buv sync\b", line):
                assert "--locked" in line or "--frozen" in line, f"{name}: {line}"


def test_dockerfile_installs_are_pinned():
    installs = [m for run in _dockerfile_runs() for m in _PIP_INSTALL.finditer(run)]
    assert installs, "the Dockerfile installs nothing?"
    bad = [m.group(0) for m in installs if not _pip_install_pinned(m.group("args"))]
    assert bad == []


@pytest.mark.parametrize("path", REQUIREMENTS, ids=lambda p: p.name)
def test_requirement_files_pin_every_package_by_hash(path):
    text = path.read_text()
    blocks = [b for b in re.split(r"\n(?=\S)", text) if b.strip() and not b.startswith("#")]
    assert blocks
    for block in blocks:
        assert re.match(r"^[A-Za-z0-9._-]+(\[[^\]]+\])?==\S+", block), block.splitlines()[0]
        assert "--hash=sha256:" in block, block.splitlines()[0]


@pytest.mark.parametrize("tool", ["prowler", "checkov"])
def test_dockerfile_scanner_versions_match_their_requirement_files(tool):
    arg = re.search(rf"^ARG {tool.upper()}_VERSION=(\S+)$", DOCKERFILE.read_text(), re.M)
    assert arg is not None
    reqs = (ROOT / "deploy" / "requirements" / f"{tool}.txt").read_text()
    assert re.search(rf"^{tool}=={re.escape(arg.group(1))} ", reqs, re.M)


def test_ci_checkov_is_the_image_checkov():
    workflow = (ROOT / ".github" / "workflows" / "cloudg.yml").read_text()
    assert "--require-hashes -r deploy/requirements/checkov.txt" in workflow


def test_fuzz_workflow_installs_atheris_by_hash():
    workflow = (ROOT / ".github" / "workflows" / "fuzz.yml").read_text()
    assert "--require-hashes -r fuzz/requirements.txt" in workflow


# ── Token permissions and dangerous patterns ──


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda p: p.name)
def test_workflow_token_starts_read_only(path):
    perms = _load(path).get("permissions")
    assert perms is not None, "no top-level permissions block"
    if isinstance(perms, str):
        assert perms == "read-all"
    else:
        assert all(v in ("read", "none") for v in perms.values()), perms


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda p: p.name)
def test_workflow_has_no_dangerous_triggers_or_injection(path):
    doc = _load(path)
    triggers = doc.get(True) or doc.get("on") or {}
    assert "pull_request_target" not in triggers
    assert "workflow_run" not in triggers
    for step in _steps(doc):
        script = step.get("run", "")
        assert "github.event." not in script, f"event data in a run step of {path.name}"
        assert "github.head_ref" not in script


def test_fuzz_workflow_is_least_privilege_and_bounded():
    doc = _load(ROOT / ".github" / "workflows" / "fuzz.yml")
    assert doc["permissions"] == {"contents": "read"}
    job = doc["jobs"]["fuzz"]
    assert "permissions" not in job
    assert job["timeout-minutes"] <= 60
    checkout = next(s for s in job["steps"] if s.get("uses", "").startswith("actions/checkout@"))
    assert checkout["with"]["persist-credentials"] is False
    assert "-max_total_time=" in (ROOT / ".github" / "workflows" / "fuzz.yml").read_text()


# ── Installers ──


def test_install_sh_pipes_nothing_into_a_shell():
    text = INSTALL_SH.read_text()
    assert not re.search(r"\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(ba|z|da)?sh\b", text)


def test_install_sh_downloads_are_pinned_by_sha256():
    text = INSTALL_SH.read_text()
    urls = dict(re.findall(r'^(\w+)_URL="([^"]+)"$', text, re.M))
    digests = dict(re.findall(r'^(\w+)_SHA256="([^"]+)"$', text, re.M))
    assert urls and set(urls) == set(digests)
    for name, digest in digests.items():
        assert _SHA256.match(digest), name
        assert f'"${name}_URL" "${name}_SHA256"' in text, f"{name} is never fetched"
    for url in urls.values():
        assert "/HEAD/" not in url and "/main/" not in url and "/master/" not in url, url
        assert "latest" not in url, url


def test_install_sh_runs_no_unverified_download():
    # Every download goes through fetch_verified, except the apt/rpm signing
    # keys that the package manager itself uses to check packages
    for line in INSTALL_SH.read_text().splitlines():
        if re.search(r"\bcurl\b", line) and "fetch_verified" not in line:
            stripped = line.strip()
            if stripped.startswith(("#", "for tool", "info", "ok", "warn")):
                continue
            assert ('curl -fsSL "$url"' in stripped) or "gpg" in stripped, stripped


def test_install_sh_npm_install_is_commit_pinned():
    for line in INSTALL_SH.read_text().splitlines():
        if re.search(r"\bnpm (install|i)\b", line):
            assert re.search(r"git\+https://\S+#[0-9a-f]{40}\b", line), line.strip()


def test_install_sh_keeps_its_messages():
    text = INSTALL_SH.read_text()
    for message in (
        "Installing Homebrew...",
        "Installing uv...",
        "Trivy installed",
        "CloudSploit installed via npm",
        "CloudSploit install failed (optional)",
        "AWS CLI v2 installed",
        "Azure CLI installed",
        "Installation complete!",
    ):
        assert message in text


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
def test_install_sh_parses():
    subprocess.run(["bash", "-n", str(INSTALL_SH)], check=True)  # noqa: S603, S607


def test_install_bat_pip_fallback_is_hashed():
    for line in INSTALL_BAT.read_text().splitlines():
        if re.search(r"^\s*pip3? install\b", line):
            assert "--require-hashes -r deploy\\requirements\\uv.txt" in line, line


def test_codeowners_names_a_default_owner():
    owners = (ROOT / ".github" / "CODEOWNERS").read_text().splitlines()
    assert any(re.match(r"^\*\s+@\w", line) for line in owners)
