##
# @file setup.py
# @brief Custom setuptools build hook to run security gates (SAST, SCA, SBOM),
#        compile gettext .po catalogs, and bundle compliance artifacts into distributions.
#
# SPDX-FileCopyrightText: 2026 Christian Tosta
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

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
REPORT_DIR = ROOT_DIR / "docs"
_SECURITY_RAN = False


def _resolve_bin(name: str) -> str:
    resolved = shutil.which(name) or shutil.which(name, path=os.defpath)
    if not resolved:
        raise RuntimeError(f"Required build tool not found in PATH: {name}")
    return resolved


def _is_safe_regular_file(path: Path, base_dir: Path) -> bool:
    if path.is_symlink() or not path.is_file():
        return False
    try:
        path.resolve().relative_to(base_dir.resolve())
        return True
    except ValueError:
        return False


def _sync_sbom_to_docs() -> list[Path]:
    """Copy generated CycloneDX SBOM (*.cdx.json) into docs/ so sdist bundles it."""
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    copied: list[Path] = []
    search_roots = [ROOT_DIR / "dist", REPORT_DIR]

    for root in search_roots:
        if not root.is_dir():
            continue
        for sbom_src in sorted(root.glob("*.dist-info/sboms/*.cdx.json")):
            if not _is_safe_regular_file(sbom_src, root):
                continue
            dest = REPORT_DIR / sbom_src.name
            if sbom_src.resolve() != dest.resolve():
                shutil.copy2(sbom_src, dest)
            if dest not in copied:
                copied.append(dest)

    return copied


def _run_security_suite() -> None:
    global _SECURITY_RAN
    if _SECURITY_RAN:
        return

    sast_ok = _is_safe_regular_file(REPORT_DIR / "sast-report.json", REPORT_DIR)
    sca_ok = _is_safe_regular_file(REPORT_DIR / "sca-report.json", REPORT_DIR)
    sbom_files = list(REPORT_DIR.glob("*.cdx.json"))
    if sast_ok and sca_ok and sbom_files:
        _SECURITY_RAN = True
        return

    if os.environ.get("RUN_SECURITY_SUITE") == "0":
        print(
            "[sshcop-build] RUN_SECURITY_SUITE=0: bypassing external SAST/SCA tools",
            file=sys.stderr,
        )
        REPORT_DIR.mkdir(parents=True, exist_ok=True)
        if not sast_ok:
            (REPORT_DIR / "sast-report.json").write_text(
                '{"results": [], "errors": []}\n', encoding="utf-8"
            )
        if not sca_ok:
            (REPORT_DIR / "sca-report.json").write_text(
                '{"dependencies": []}\n', encoding="utf-8"
            )
        if not sbom_files:
            root_str = str(ROOT_DIR)
            if root_str not in sys.path:
                sys.path.insert(0, root_str)
            try:
                from tests.test_security_extract_sbom import (
                    test_generate_pep770_cyclonedx_sbom,
                )
            except ImportError as exc:
                raise RuntimeError(
                    "Security test modules under tests/ are required to generate SBOM."
                ) from exc
            test_generate_pep770_cyclonedx_sbom()
            _sync_sbom_to_docs()
        _SECURITY_RAN = True
        return

    root_str = str(ROOT_DIR)
    if root_str not in sys.path:
        sys.path.insert(0, root_str)

    try:
        from tests.test_security_extract_sbom import test_generate_pep770_cyclonedx_sbom
        from tests.test_security_sast_analysis import test_bandit_sast_clean
        from tests.test_security_sca_analysis import test_pip_audit_sca_clean
    except ImportError as exc:
        raise RuntimeError(
            "Security test modules under tests/ are required to generate SBOM and reports."
        ) from exc

    test_generate_pep770_cyclonedx_sbom()
    _sync_sbom_to_docs()
    test_bandit_sast_clean()
    test_pip_audit_sca_clean()

    _SECURITY_RAN = True


class _AssetsMixin:
    def _get_mo_targets(self) -> list[tuple[str, str, str]]:
        targets: list[tuple[str, str, str]] = []
        build_base = getattr(self, "build_temp", "build")
        for po_path in sorted(glob.glob("po/*.po")):
            lang = os.path.splitext(os.path.basename(po_path))[0]
            out_dir = os.path.join(build_base, "locale", lang, "LC_MESSAGES")
            mo_path = os.path.join(out_dir, "sshcop.mo")
            targets.append((lang, po_path, mo_path))
        return targets

    def _compile_mo_catalogs(self) -> None:
        msgfmt_bin = _resolve_bin("msgfmt")
        for _lang, po_path, mo_path in self._get_mo_targets():
            os.makedirs(os.path.dirname(mo_path), exist_ok=True)
            subprocess.run(
                [msgfmt_bin, "--check", po_path, "-o", mo_path],
                timeout=30,
                check=True,
            )

    def _register_assets(self) -> None:
        generated_dests: set[str] = set()
        new_entries: list[tuple[str, list[str]]] = []

        # Register compiled gettext .mo catalogs
        for lang, _po_path, mo_path in self._get_mo_targets():
            dest = f"share/locale/{lang}/LC_MESSAGES"
            generated_dests.add(dest)
            new_entries.append((dest, [mo_path]))

        # Register man pages by section (avoiding duplicates with pyproject.toml)
        sections: dict[str, list[str]] = {}
        for man_path in sorted(glob.glob("man/*.[1-8]")):
            section = os.path.splitext(man_path)[1].lstrip(".")
            sections.setdefault(section, []).append(man_path)

        for section, files in sections.items():
            dest = f"share/man/man{section}"
            generated_dests.add(dest)
            new_entries.append((dest, files))

        # Register third-party integration drop-ins preserving subdirectory structure
        integration_groups: dict[str, list[str]] = {}
        for int_path in sorted(glob.glob("integrations/**/*", recursive=True)):
            if os.path.isfile(int_path):
                rel_dir = os.path.dirname(int_path)
                dest = f"share/doc/sshcop/{rel_dir}" if rel_dir else "share/doc/sshcop"
                integration_groups.setdefault(dest, []).append(int_path)

        for dest, files in integration_groups.items():
            generated_dests.add(dest)
            new_entries.append((dest, files))

        # Register generated SAST and SCA reports (SBOM is injected into .dist-info/sboms/)
        doc_reports: list[str] = []
        for report_name in ("sast-report.json", "sca-report.json"):
            report_path = Path("docs") / report_name
            if report_path.is_file():
                doc_reports.append(str(report_path))
        if doc_reports:
            dest = "share/doc/sshcop"
            generated_dests.add(dest)
            new_entries.append((dest, doc_reports))

        existing_other = [
            (dest, files)
            for dest, files in (self.distribution.data_files or [])
            if dest not in generated_dests
        ]
        self.distribution.data_files = existing_other + new_entries


class BuildPyWithAssets(_AssetsMixin, build_py):
    def finalize_options(self) -> None:
        super().finalize_options()
        self._register_assets()

    def run(self) -> None:
        _run_security_suite()
        self._register_assets()
        self._compile_mo_catalogs()
        super().run()


class CustomBdistWheel(_AssetsMixin, _bdist_wheel):
    def run(self) -> None:
        _run_security_suite()
        self._register_assets()
        self._compile_mo_catalogs()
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
                sbom_files = [
                    f
                    for f in sorted(REPORT_DIR.glob("*.cdx.json"))
                    if _is_safe_regular_file(f, REPORT_DIR)
                ]
                if not sbom_files:
                    continue

                tmp_whl = whl_path.with_suffix(".whl.tmp")
                existing_names = set(zin.namelist())
                record_lines = [
                    line for line in zin.read(record_name).decode("utf-8").splitlines()
                ]
                recorded_paths = {
                    line.split(",", 1)[0] for line in record_lines if line
                }

                with zipfile.ZipFile(
                    tmp_whl, "w", compression=zipfile.ZIP_DEFLATED
                ) as zout:
                    for item in zin.infolist():
                        if item.filename == record_name:
                            continue
                        with zin.open(item, "r") as src_stream:
                            zout.writestr(item, src_stream.read())

                    for sbom_file in sbom_files:
                        arcname = f"{dist_info_name}/sboms/{sbom_file.name}"
                        if arcname in existing_names:
                            continue
                        data = sbom_file.read_bytes()
                        digest = (
                            base64.urlsafe_b64encode(hashlib.sha256(data).digest())
                            .rstrip(b"=")
                            .decode("ascii")
                        )
                        zout.writestr(arcname, data)
                        if arcname not in recorded_paths:
                            record_lines.append(f"{arcname},sha256={digest},{len(data)}")
                            recorded_paths.add(arcname)

                    zout.writestr(
                        record_name, ("\n".join(record_lines) + "\n").encode("utf-8")
                    )
                tmp_whl.replace(whl_path)


class CustomSdist(_sdist):
    def run(self) -> None:
        _run_security_suite()
        super().run()


setup(
    cmdclass={
        "sdist": CustomSdist,
        "build_py": BuildPyWithAssets,
        "bdist_wheel": CustomBdistWheel,
    }
)
