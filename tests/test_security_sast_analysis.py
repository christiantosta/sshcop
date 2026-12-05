# -*- coding: utf-8 -*-
## @file tests/test_security_sast_analysis.py
#  @brief Offline Bandit static application security testing (SAST) check.
#
#  SPDX-FileCopyrightText: 2026 Christian Tosta
#  SPDX-License-Identifier: GPL-3.0-only

import json
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.security

ROOT_DIR = Path(__file__).resolve().parent.parent
DIST_DIR = ROOT_DIR / "doc"


@pytest.mark.offline
def test_bandit_sast_clean() -> None:
    DIST_DIR.mkdir(parents=True, exist_ok=True)
    report_path = DIST_DIR / "sast-report.json"

    cmd = [
        sys.executable,
        "-m",
        "bandit",
        "-c",
        str(ROOT_DIR / "pyproject.toml"),
        "-r",
        str(ROOT_DIR / "sshcop"),
        "-f",
        "json",
        "-o",
        str(report_path),
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False)
    assert report_path.exists(), f"Bandit did not generate a report: {res.stderr}"

    report = json.loads(report_path.read_text(encoding="utf-8"))
    results = report.get("results", [])
    assert res.returncode == 0 and len(results) == 0, (
        f"Bandit found {len(results)} issue(s):\n{json.dumps(results, indent=2)}"
    )
