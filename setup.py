# -*- coding: utf-8 -*-
## @file setup.py
#  @brief Custom setuptools build hook to run security gates (SAST, SCA, SBOM),
#         compile gettext .po catalogs, and bundle compliance artifacts into distributions.
#
#  SPDX-FileCopyrightText: 2026 Christian Tosta
#  SPDX-License-Identifier: GPL-3.0-only

import base64
import glob
import hashlib
import os
import shutil
import subprocess
import sys
import zipfile

from pathlib import Path
from setuptools import setup
from setuptools.command.bdist_wheel import bdist_wheel as _bdist_wheel
from setuptools.command.build_py import build_py
from setuptools.command.sdist import sdist as _sdist

ROOT_DIR = Path(__file__).resolve().parent
REPORT_DIR = ROOT_DIR / "doc"
_SECURITY_RAN = False


def _resolve_bin(name: str) -> str:
    return shutil.which(name) or shutil.which(name, path=os.defpath) or name


def _is_safe_regular_file(path: Path, base_dir: Path) -> bool:
    if path.is_symlink() or not path.is_file():
        return False
    try:
        path.resolve().relative_to(base_dir.resolve())
        return True
    except ValueError:
        return False


def _run_security_suite() -> None:
    global _SECURITY_RAN
    if _SECURITY_RAN:
        return

    sast_ok = _is_safe_regular_file(REPORT_DIR / "sast-report.json", REPORT_DIR)
    sca_ok = _is_safe_regular_file(REPORT_DIR / "sca-report.json", REPORT_DIR)
    if sast_ok and sca_ok:
        _SECURITY_RAN = True
        return

    sys.path.insert(0, str(ROOT_DIR))
    from tests.test_security_extract_sbom import test_generate_pep770_cyclonedx_sbom
    from tests.test_security_sast_analysis import test_bandit_sast_clean
    from tests.test_security_sca_analysis import test_pip_audit_sca_clean

    test_generate_pep770_cyclonedx_sbom()
    test_bandit_sast_clean()
    if os.environ.get("SSHCOP_OFFLINE") != "1":
        test_pip_audit_sca_clean()
    else:
        REPORT_DIR.mkdir(parents=True, exist_ok=True)
        (REPORT_DIR / "sca-report.json").write_text('{"dependencies": []}\n', encoding="utf-8")

    _SECURITY_RAN = True


class BuildPyWithAssets(build_py):
    def finalize_options(self):
        super().finalize_options()
        self._register_assets()

    def _get_mo_targets(self):
        targets = []
        build_base = getattr(self, "build_temp", "build")
        for po_path in sorted(glob.glob("po/*.po")):
            lang = os.path.splitext(os.path.basename(po_path))[0]
            out_dir = os.path.join(build_base, "locale", lang, "LC_MESSAGES")
            mo_path = os.path.join(out_dir, "sshcop.mo")
            targets.append((lang, po_path, mo_path))
        return targets

    def _register_assets(self):
        data_files = list(self.distribution.data_files or [])
        existing_dests = {dest for dest, _ in data_files}

        # Register compiled gettext .mo catalogs
        for lang, _po_path, mo_path in self._get_mo_targets():
            dest = f"share/locale/{lang}/LC_MESSAGES"
            if dest not in existing_dests:
                data_files.append((dest, [mo_path]))

        # Register man pages by section (avoiding duplicates with pyproject.toml)
        sections = {}
        for man_path in sorted(glob.glob("man/*.[1-8]")):
            section = os.path.splitext(man_path)[1].lstrip(".")
            sections.setdefault(section, []).append(man_path)

        for section, files in sections.items():
            dest = f"share/man/man{section}"
            if dest not in existing_dests:
                data_files.append((dest, files))

        # Register session isolation & jail examples
        example_files = sorted(glob.glob("examples/*"))
        if example_files and "share/doc/sshcop/examples" not in existing_dests:
            data_files.append(("share/doc/sshcop/examples", example_files))

        # Register generated SAST/SCA audit reports (created during BuildPyWithAssets.run)
        if "share/doc/sshcop" not in existing_dests:
            data_files.append(
                ("share/doc/sshcop", ["doc/sast-report.json", "doc/sca-report.json"])
            )

        self.distribution.data_files = data_files

    def run(self):
        msgfmt_bin = _resolve_bin("msgfmt")
        for _lang, po_path, mo_path in self._get_mo_targets():
            os.makedirs(os.path.dirname(mo_path), exist_ok=True)
            subprocess.run(
                [msgfmt_bin, "--check", po_path, "-o", mo_path],
                timeout=30,
                check=True,
            )
        super().run()
        _run_security_suite()


class CustomBdistWheel(_bdist_wheel):
    def run(self):
        super().run()

        # Inject PEP 770 SBOM into the generated .whl and update RECORD
        dist_dir = Path(self.dist_dir)
        for whl_path in sorted(dist_dir.glob("*.whl")):
            with zipfile.ZipFile(whl_path, "r") as zin:
                record_name = next(
                    (n for n in zin.namelist() if n.endswith(".dist-info/RECORD")), None
                )
                if not record_name:
                    continue
                dist_info_name = record_name.rsplit("/", 1)[0]
                staged_sbom_dir = REPORT_DIR / dist_info_name / "sboms"
                if not staged_sbom_dir.is_dir() or staged_sbom_dir.is_symlink():
                    continue
                sbom_files = [
                    f for f in sorted(staged_sbom_dir.glob("*.cdx.json"))
                    if _is_safe_regular_file(f, REPORT_DIR)
                ]
                if not sbom_files:
                    continue

                tmp_whl = whl_path.with_suffix(".whl.tmp")
                record_lines = [
                    line for line in zin.read(record_name).decode("utf-8").splitlines()
                ]
                with zipfile.ZipFile(tmp_whl, "w", compression=zipfile.ZIP_DEFLATED) as zout:
                    for item in zin.infolist():
                        if item.filename == record_name:
                            continue
                        zout.writestr(item, zin.read(item.filename))
                    for sbom_file in sbom_files:
                        arcname = f"{dist_info_name}/sboms/{sbom_file.name}"
                        if arcname in zin.namelist():
                            continue
                        data = sbom_file.read_bytes()
                        digest = base64.urlsafe_b64encode(
                            hashlib.sha256(data).digest()
                        ).rstrip(b"=").decode("ascii")
                        zout.writestr(arcname, data)
                        record_lines.append(f"{arcname},sha256={digest},{len(data)}")
                    zout.writestr(record_name, ("\n".join(record_lines) + "\n").encode("utf-8"))
                tmp_whl.replace(whl_path)

class CustomSdist(_sdist):
    def run(self):
        _run_security_suite()
        super().run()

setup(
    cmdclass={
        "sdist": CustomSdist,
        "build_py": BuildPyWithAssets,
        "bdist_wheel": CustomBdistWheel,
    }
)
