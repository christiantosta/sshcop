# -*- coding: utf-8 -*-
## @file tests/test_security_sca_analysis.py
#  @brief Online pip-audit software composition analysis (SCA) vulnerability check.
#
#  SPDX-FileCopyrightText: 2026 Christian Tosta
#  SPDX-License-Identifier: GPL-3.0-only

import json
import subprocess
import sys
from pathlib import Path
import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
DIST_DIR = ROOT_DIR / "doc"


@pytest.mark.online
@pytest.mark.security
def test_pip_audit_sca_clean() -> None:
    DIST_DIR.mkdir(parents=True, exist_ok=True)
    report_path = DIST_DIR / "sca-report.json"

    cmd = [
        sys.executable,
        "-m",
        "pip_audit",
        "--progress-spinner",
        "off",
        "-f",
        "json",
        "-o",
        str(report_path),
        str(ROOT_DIR),
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=120, check=False)
    assert res.returncode == 0, (
        f"Vulnerabilities found by pip-audit:\n{res.stdout}\n{res.stderr}"
    )
    assert report_path.exists(), "pip-audit did not generate a JSON report"

    report = json.loads(report_path.read_text(encoding="utf-8"))
    vulns = [
        dep
        for dep in report.get("dependencies", [])
        if dep.get("vulns")
    ]
    assert len(vulns) == 0, f"Found vulnerabilities: {json.dumps(vulns, indent=2)}"
