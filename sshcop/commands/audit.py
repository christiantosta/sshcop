##
# @file sshcop/commands/audit.py
# @brief Security and configuration audit command for sshcop CLI.
#
# SPDX-FileCopyrightText: 2026 Christian Tosta
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import os
import shutil
import stat
import time
from collections.abc import Iterable, Mapping, Sequence
from os import PathLike
from pathlib import Path
from typing import Any

from sshcop import _
from sshcop.config import ConfigLoader, ConfigParser, ConfigValidationError
from sshcop.resolvers import GEOIP_DB_PATH, InterfaceResolver

AuditSection = tuple[str, str, list[str]]
PathInput = str | PathLike[str]


class ConfigAuditor:
    """Audits configuration files, permissions, policy posture, and runtime dependencies."""

    def __init__(
        self,
        schema_path: PathInput | None = None,
        require_jsonschema: bool = True,
        interface_resolver: InterfaceResolver | None = None,
    ) -> None:
        self.loader = ConfigLoader(
            schema_path=schema_path,
            require_jsonschema=require_jsonschema,
        )
        self.parser = ConfigParser(schema_path=schema_path)
        self.interface_resolver: InterfaceResolver = (
            interface_resolver or InterfaceResolver()
        )

    @staticmethod
    def _format_mode_10(st_mode: int) -> str:
        is_dir = stat.S_ISDIR(st_mode)
        kind = "d" if is_dir else "-"
        perms = "".join(
            ch if (st_mode & bit) else "-"
            for bit, ch in (
                (stat.S_IRUSR, "r"),
                (stat.S_IWUSR, "w"),
                (stat.S_IXUSR, "x"),
                (stat.S_IRGRP, "r"),
                (stat.S_IWGRP, "w"),
                (stat.S_IXGRP, "x"),
                (stat.S_IROTH, "r"),
                (stat.S_IWOTH, "w"),
                (stat.S_IXOTH, "x"),
            )
        )
        return f"{kind}{perms}"

    @classmethod
    def _check_file_permission(cls, path_str: PathInput) -> tuple[str, str]:
        p = Path(path_str)
        if p.is_symlink():
            return ("WARN", f"symlink {path_str}")
        if not p.exists():
            return ("WARN", f"missing  {path_str}")

        st = p.stat()
        mode_str = cls._format_mode_10(st.st_mode)
        mode = stat.S_IMODE(st.st_mode)
        euid = os.geteuid() if hasattr(os, "geteuid") else 0
        if st.st_uid not in (0, euid):
            return ("WARN", f"{mode_str} {path_str} (unexpected owner uid={st.st_uid})")
        if mode & 0o002:
            return ("FAIL", f"{mode_str} {path_str} (world-writable)")
        if mode & 0o022:
            return ("WARN", f"{mode_str} {path_str} (group-writable)")
        return ("OK", f"{mode_str} {path_str}")

    @staticmethod
    def _worst_status(statuses: Iterable[str]) -> str:
        order = {"OK": 0, "INFO": 1, "WARN": 2, "FAIL": 3}
        status_list = list(statuses)
        if not status_list:
            return "OK"
        return max(status_list, key=lambda s: order.get(s, 0))

    def _run_config_check(
        self, layer_paths: Sequence[PathInput] | None
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        merged = self.loader.load_and_merge(layer_paths, validate=True)
        parsed = self.parser.parse(merged, prune=False)
        return merged, parsed

    def _permissions_section(
        self, layer_paths: Sequence[PathInput] | None
    ) -> AuditSection:
        perm_statuses: list[str] = []
        perm_lines: list[str] = []
        for lp in layer_paths or ():
            if not lp:
                continue
            st_level, detail = self._check_file_permission(lp)
            perm_statuses.append(st_level)
            perm_lines.append(detail)
        return (
            self._worst_status(perm_statuses),
            _("File permissions:"),
            perm_lines,
        )

    @staticmethod
    def _geoip_section(sshd_cfg: Mapping[str, Any]) -> AuditSection:
        geoip_path = sshd_cfg.get("geoip_db") or GEOIP_DB_PATH
        if os.path.isfile(geoip_path):
            return ("OK", _("GeoIP database:"), [f"- {geoip_path}"])
        return ("WARN", _("GeoIP database:"), [f"- missing {geoip_path}"])

    @staticmethod
    def _required_binaries(sshd_cfg: Mapping[str, Any]) -> list[tuple[str, str]]:
        endpoints = sshd_cfg.get("endpoints") or {}
        outbound_cfg = sshd_cfg.get("outbound") or {}
        allow_cfg = outbound_cfg.get("allow")
        has_jump = any(
            isinstance(ep, dict) and (ep.get("jump_host") or ep.get("jump"))
            for ep in endpoints.values()
        )
        allow_has_fp = (
            bool(allow_cfg.get("fingerprints"))
            if isinstance(allow_cfg, dict)
            else any(
                isinstance(item, dict) and item.get("fingerprints")
                for item in (allow_cfg or ())
            )
        )
        has_fp = allow_has_fp or any(
            isinstance(ep, dict) and ep.get("fingerprints") for ep in endpoints.values()
        )

        needed_bins: list[tuple[str, str]] = []
        if has_jump:
            needed_bins.append(("ssh", "FAIL"))
        if has_fp:
            needed_bins.extend([("ssh-keyscan", "WARN"), ("ssh-keygen", "WARN")])
        return needed_bins

    def _external_tools_section(self, sshd_cfg: Mapping[str, Any]) -> AuditSection:
        tool_statuses: list[str] = []
        tool_lines: list[str] = []
        for bin_name, fail_level in self._required_binaries(sshd_cfg):
            found_path = shutil.which(bin_name)
            if found_path:
                tool_statuses.append("OK")
                tool_lines.append(f"- {found_path}")
            else:
                tool_statuses.append(fail_level)
                tool_lines.append(f"- missing {bin_name}")

        if not tool_lines:
            tool_lines.append("- none required")
        return (
            self._worst_status(tool_statuses),
            _("External tools:"),
            tool_lines,
        )

    def _prefer_interfaces_section(
        self, sshd_cfg: Mapping[str, Any]
    ) -> AuditSection | None:
        known_ifaces = set(self.interface_resolver._load_local_interfaces().values())
        prefer_profiles = sshd_cfg.get("prefer") or {}
        iface_statuses: list[str] = []
        iface_lines: list[str] = []
        for prof_name, prof_cfg in prefer_profiles.items():
            if not isinstance(prof_cfg, dict):
                continue
            for iface in prof_cfg.get("interfaces") or ():
                if "*" in iface:
                    continue
                if iface in known_ifaces:
                    iface_statuses.append("OK")
                    iface_lines.append(f"- {iface} ({prof_name})")
                else:
                    iface_statuses.append("INFO")
                    iface_lines.append(f"- {iface} ({prof_name}, not present)")
        if not iface_lines:
            return None
        return (
            self._worst_status(iface_statuses),
            _("Prefer interfaces:"),
            iface_lines,
        )

    def _collect_sections(
        self,
        layer_paths: Sequence[PathInput] | None,
        merged_cfg: Mapping[str, Any],
        parsed_cfg: Mapping[str, Any],
    ) -> list[AuditSection]:
        sshd_cfg = (parsed_cfg or merged_cfg or {}).get("sshd") or {}
        sections: list[AuditSection] = [
            (
                "OK",
                _("Configuration check:"),
                [f"- loaded {lp}" for lp in (layer_paths or ()) if lp],
            ),
            self._permissions_section(layer_paths),
            self._geoip_section(sshd_cfg),
            self._external_tools_section(sshd_cfg),
        ]
        prefer_sec = self._prefer_interfaces_section(sshd_cfg)
        if prefer_sec is not None:
            sections.append(prefer_sec)
        return sections

    def run(
        self, layer_paths: Sequence[PathInput] | None, quiet: bool = False
    ) -> int:
        started_at = time.perf_counter()
        sections: list[AuditSection] = []
        has_fail = False

        try:
            merged, parsed = self._run_config_check(layer_paths)
            sections = self._collect_sections(layer_paths, merged, parsed)
            has_fail = any(status == "FAIL" for status, _title, _lines in sections)
        except (ConfigValidationError, ValueError, OSError) as exc:
            has_fail = True
            sections = [
                ("FAIL", _("Configuration check:"), [f"- {exc}"]),
            ]

        elapsed_sec = time.perf_counter() - started_at

        if not quiet:
            print(_("Auditing SSHCop:"))
            for status, title, lines in sections:
                print(f"  {status} {title}")
                for line in lines:
                    print(f"    {line}")
            print()
            print(_("Audit time: {sec:.3f} sec").format(sec=elapsed_sec))

        return 1 if has_fail else 0
