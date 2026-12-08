##
# @file sshcop/commands/dump.py
# @brief Effective/normalized YAML configuration dump command (-d|--dump) for sshcop.
#
# SPDX-FileCopyrightText: 2026 Christian Tosta
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import sys
from collections.abc import Sequence
from os import PathLike

from sshcop import _
from sshcop.config import ConfigLoader, ConfigParser, ConfigValidationError


class ConfigDumper:
    """Loads, merges, normalizes, and prints the effective YAML configuration."""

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
        prune: bool = True,
        quiet: bool = False,
    ) -> int:
        try:
            merged = self.loader.load_and_merge(layer_paths, validate=True)
            parsed = self.parser.parse(merged, prune=prune)
            rendered = self.parser.to_yaml(parsed)
        except (ConfigValidationError, ValueError, OSError) as exc:
            if not quiet:
                sys.stderr.write(_("CONFIG DUMP FAILED: {err}\n").format(err=exc))
            return 1

        if not quiet:
            sys.stdout.write(rendered)
        return 0
