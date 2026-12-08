##
# @file sshcop/commands/check.py
# @brief Configuration validation and summary command for sshcop CLI.
#
# SPDX-FileCopyrightText: 2026 Christian Tosta
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

from collections.abc import Sequence
from os import PathLike

from sshcop import _
from sshcop.config import ConfigLoader, ConfigParser, ConfigValidationError


class ConfigChecker:
    """Validates SSHCop configuration layers, schema, and normalized policies."""

    def __init__(
        self,
        schema_path: str | PathLike[str] | None = None,
        require_jsonschema: bool = True,
    ) -> None:
        self.loader = ConfigLoader(
            schema_path=schema_path,
            require_jsonschema=require_jsonschema,
        )
        self.parser = ConfigParser(schema_path=schema_path)

    def run(
        self,
        layer_paths: Sequence[str | PathLike[str]],
        quiet: bool = False,
    ) -> int:
        try:
            merged = self.loader.load_and_merge(layer_paths, validate=True)
            parsed = self.parser.parse(merged, prune=False)
        except (ConfigValidationError, ValueError, OSError) as exc:
            if not quiet:
                print(_("CONFIG CHECK FAILED: {err}").format(err=exc))
            return 1

        if not quiet:
            sshd_cfg = parsed.get("sshd") or {}
            prefer_count = len(sshd_cfg.get("prefer") or {})
            networks_count = len(sshd_cfg.get("networks") or {})
            endpoints_count = len(sshd_cfg.get("endpoints") or {})
            print(
                _(
                    "Configuration valid (prefer profiles: {prefer}, networks: {nets}, endpoints: {eps})"
                ).format(
                    prefer=prefer_count,
                    nets=networks_count,
                    eps=endpoints_count,
                )
            )
        return 0
