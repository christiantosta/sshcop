##
# @file sshcop/config/writer.py
# @brief Safe YAML configuration writer with descriptor checks and atomic replacement.
#
# SPDX-FileCopyrightText: 2026 Christian Tosta
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import os
import stat
import tempfile
from pathlib import Path
from typing import Any

from sshcop.config.base import BaseConfigHandler
from sshcop.config.loader import ConfigLoader, ConfigValidationError
from sshcop.config.parser import ConfigParser


class ConfigWriter(BaseConfigHandler):
    """Validates, normalizes, and atomically writes SSHCop YAML configuration files."""

    def __init__(
        self,
        schema_path: str | os.PathLike[str] | None = None,
        require_jsonschema: bool = True,
    ) -> None:
        super().__init__(schema_path=schema_path)
        self.loader = ConfigLoader(
            schema_path=self.schema_path,
            require_jsonschema=require_jsonschema,
        )
        self.parser = ConfigParser(schema_path=self.schema_path)

    @staticmethod
    def _assert_not_symlink_target(target_path: str | os.PathLike[str]) -> None:
        """Reject symlinks at the target path before creating or replacing a file."""
        p = Path(target_path)
        if p.is_symlink():
            raise ValueError(f"Refusing to write through symlink: {target_path}")

    @staticmethod
    def _preserve_mode_if_exists(
        target_path: str | os.PathLike[str], default_mode: int = 0o600
    ) -> int:
        """Return existing regular file mode if present and safe, otherwise default_mode."""
        p = Path(target_path)
        if not p.exists() and not p.is_symlink():
            return default_mode
        if p.is_symlink():
            raise ValueError(f"Refusing to inspect symlink target: {target_path}")

        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(str(p), flags)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(f"Refusing non-regular target file: {target_path}")
            return stat.S_IMODE(st.st_mode)
        finally:
            os.close(fd)

    @staticmethod
    def _write_descriptor_and_sync(fd: int, payload: bytes, mode: int) -> None:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("Temporary descriptor does not refer to a regular file")

        os.fchmod(fd, mode)

        view = memoryview(payload)
        total_written = 0
        while total_written < len(view):
            written = os.write(fd, view[total_written:])
            if written <= 0:
                raise OSError("Short write while writing configuration file")
            total_written += written

        os.fsync(fd)

    def write_yaml_file(
        self,
        file_path: str | os.PathLike[str],
        config_data: dict[str, Any],
        validate: bool = True,
        prune: bool = False,
        default_mode: int = 0o600,
    ) -> None:
        """Validate, normalize, and atomically write YAML data to file_path."""
        if not isinstance(config_data, dict):
            raise ConfigValidationError("Configuration data must be a mapping")

        self._assert_not_symlink_target(file_path)
        mode = self._preserve_mode_if_exists(file_path, default_mode=default_mode)

        normalized = self.parser.parse(config_data, prune=prune)
        if validate:
            self.loader.validate_schema(normalized)

        serialized = self.parser.to_yaml(normalized).encode("utf-8")

        target = Path(file_path)
        parent = target.parent
        dir_mode = 0o750 if os.geteuid() == 0 else 0o700
        parent.mkdir(parents=True, exist_ok=True, mode=dir_mode)

        tmp_path: Path | None = None
        try:
            fd, tmp_name = tempfile.mkstemp(
                prefix=f".{target.name}.", suffix=".tmp", dir=str(parent)
            )
            tmp_path = Path(tmp_name)
            try:
                self._write_descriptor_and_sync(fd, serialized, mode)
            finally:
                os.close(fd)

            # Re-check symlink status immediately before os.replace to narrow TOCTOU window.
            self._assert_not_symlink_target(file_path)
            os.replace(str(tmp_path), str(target))
            tmp_path = None
        except Exception as exc:
            if tmp_path is not None:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass
            if isinstance(exc, (ConfigValidationError, ValueError)):
                raise
            raise OSError(
                f"Failed to write configuration file {file_path}: {exc}"
            ) from exc

    def update_yaml_file(
        self,
        file_path: str | os.PathLike[str],
        patch_data: dict[str, Any] | None,
        validate: bool = True,
        prune: bool = False,
    ) -> dict[str, Any]:
        """Load an existing YAML config safely, merge patch_data, and write atomically."""
        existing: dict[str, Any] = {}
        if Path(file_path).exists():
            existing = self.loader.load_yaml_file(file_path)
        merged = self.loader.merge_dicts(existing, patch_data or {})
        self.write_yaml_file(
            file_path=file_path,
            config_data=merged,
            validate=validate,
            prune=prune,
        )
        return merged
