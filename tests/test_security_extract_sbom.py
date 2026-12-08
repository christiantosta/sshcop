##
# @file tests/test_security_extract_sbom.py
# @brief Offline PEP 770 CycloneDX SBOM generation and verification test.
#
# SPDX-FileCopyrightText: 2026 Christian Tosta
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import tomllib

import sshcop

ROOT_DIR = Path(__file__).resolve().parent.parent
DIST_DIR = ROOT_DIR / "dist"


def _normalize_dist_name(name: str) -> str:
    return re.sub(r"[-_.]+", "_", name).lower()


def _get_project_metadata() -> tuple[str, str]:
    pyproject_path = ROOT_DIR / "pyproject.toml"
    with pyproject_path.open("rb") as f:
        data = tomllib.load(f)
    name = str(data["project"]["name"])
    return _normalize_dist_name(name), str(sshcop.__version__)


def _load_sbom(sbom_path: Path) -> dict[str, Any]:
    data = json.loads(sbom_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise TypeError("CycloneDX SBOM root must be a JSON object")
    return data


@pytest.mark.offline
@pytest.mark.security
def test_generate_pep770_cyclonedx_sbom() -> None:
    name, version = _get_project_metadata()

    pep770_sbom_dir = DIST_DIR / f"{name}-{version}.dist-info" / "sboms"
    pep770_sbom_dir.mkdir(parents=True, exist_ok=True)
    sbom_path = pep770_sbom_dir / f"{name}-{version}.cdx.json"

    venv_prefix = Path(sys.prefix)
    cmd = [
        sys.executable,
        "-m",
        "cyclonedx_py",
        "environment",
        str(venv_prefix),
        "--pyproject",
        str(ROOT_DIR / "pyproject.toml"),
        "-o",
        str(sbom_path),
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False)
    assert res.returncode == 0, f"Failed to generate CycloneDX SBOM: {res.stderr}"
    assert sbom_path.exists(), f"SBOM not found at {sbom_path}"

    sbom = _load_sbom(sbom_path)
    assert sbom.get("bomFormat") == "CycloneDX"
    assert "specVersion" in sbom
    assert len(sbom.get("components", [])) > 0, "Generated SBOM has no components"
