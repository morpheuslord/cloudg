"""install.sh installs the same uv release the Docker image and uv.txt pin."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _install_sh_uv() -> str:
    text = (ROOT / "install.sh").read_text()
    m = re.search(
        r'UV_INSTALLER_URL="https://github\.com/astral-sh/uv/releases/download/([0-9.]+)/uv-installer\.sh"',
        text,
    )
    assert m, "install.sh no longer pins uv-installer.sh by release"
    return m.group(1)


def test_install_sh_uv_matches_docker_image():
    m = re.search(r"ghcr\.io/astral-sh/uv:([0-9.]+)@sha256:", (ROOT / "Dockerfile").read_text())
    assert m
    assert _install_sh_uv() == m.group(1)


def test_install_sh_uv_matches_uv_requirements():
    m = re.search(r"^uv==([0-9.]+)", (ROOT / "deploy/requirements/uv.txt").read_text(), re.M)
    assert m
    assert _install_sh_uv() == m.group(1)


def test_install_sh_uv_installer_has_a_sha256():
    text = (ROOT / "install.sh").read_text()
    assert re.search(r'^UV_INSTALLER_SHA256="[0-9a-f]{64}"$', text, re.M)
