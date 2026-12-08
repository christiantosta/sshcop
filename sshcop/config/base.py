##
# @file sshcop/config/base.py
# @brief Base class with safe file descriptor handling and shared config helpers.
#
# SPDX-FileCopyrightText: 2026 Christian Tosta
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import copy
import os
import stat
from collections.abc import Iterable
from typing import Any

import yaml


class BaseConfigHandler:
    """Shared file I/O, descriptor verification, schema path, and normalization helpers."""

    DEFAULT_MAP_KEYS: tuple[str, ...] = ("networks", "endpoints", "inbound", "outbound")

    def __init__(self, schema_path: str | os.PathLike[str] | None = None) -> None:
        self.schema_path: str = (
            os.fspath(schema_path)
            if schema_path is not None
            else self._default_schema_path()
        )

    @staticmethod
    def _default_schema_path() -> str:
        env_path = os.environ.get("SSHCOP_SCHEMA_PATH")
        if env_path:
            return env_path
        from sshcop import SCHEMA_PATH

        return SCHEMA_PATH

    @staticmethod
    def _validate_file_security(fd: int, file_path: str | os.PathLike[str]) -> None:
        """Enforce regular file type and safe ownership/permissions on an open descriptor."""
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Refusing non-regular configuration file: {file_path}")
        if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise ValueError(
                f"Refusing group/world-writable configuration file: {file_path}"
            )
        euid = os.geteuid()
        if euid == 0 and st.st_uid != 0:
            raise ValueError(
                f"Refusing configuration file not owned by root: {file_path}"
            )
        if euid != 0 and st.st_uid not in (0, euid):
            raise ValueError(
                f"Refusing untrusted owner ({st.st_uid}) for configuration file: {file_path}"
            )

    @classmethod
    def read_regular_file_safely(
        cls, file_path: str | os.PathLike[str], max_bytes: int = 1_048_576
    ) -> str:
        """Open a regular file using O_NOFOLLOW + fstat and return its UTF-8 text."""
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(file_path, flags)
        try:
            cls._validate_file_security(fd, file_path)
            st = os.fstat(fd)
            if st.st_size > max_bytes:
                raise ValueError(
                    f"Configuration file exceeds maximum size ({max_bytes} bytes): {file_path}"
                )

            chunks: list[bytes] = []
            total = 0
            while True:
                data = os.read(fd, 65536)
                if not data:
                    break
                total += len(data)
                if total > max_bytes:
                    raise ValueError(
                        f"Configuration file exceeded size limit while reading: {file_path}"
                    )
                chunks.append(data)
            return b"".join(chunks).decode("utf-8")
        finally:
            os.close(fd)

    @staticmethod
    def deep_clone(data: Any) -> Any:
        return copy.deepcopy(data)

    @staticmethod
    def is_future_version(version_val: Any) -> bool:
        if version_val is None or isinstance(version_val, bool):
            return False
        try:
            major_str = str(version_val).strip().split(".", 1)[0]
            return int(major_str) > 2
        except (ValueError, TypeError):
            return False

    @classmethod
    def apply_none_defaults(
        cls,
        raw_config: dict[str, Any] | None,
        map_keys: Iterable[str] | None = None,
    ) -> dict[str, Any]:
        """Ensure root mapping, sshd mapping, and None map sections become empty dicts."""
        keys = tuple(map_keys) if map_keys is not None else cls.DEFAULT_MAP_KEYS
        cfg: dict[str, Any] = (
            cls.deep_clone(raw_config) if isinstance(raw_config, dict) else {}
        )

        if (
            "sshd" not in cfg
            or cfg["sshd"] is None
            or not isinstance(cfg["sshd"], dict)
        ):
            cfg["sshd"] = {}

        sshd = cfg["sshd"]
        for key in keys:
            if key in sshd and sshd[key] is None:
                sshd[key] = {}

        if "prefer" in sshd and sshd["prefer"] is None:
            sshd["prefer"] = {}

        return cfg

    @classmethod
    def _is_empty_container(cls, value: Any) -> bool:
        return value is None or (
            isinstance(value, (dict, list)) and len(value) == 0
        )

    @classmethod
    def prune_empty(cls, value: Any) -> Any:
        """Recursively remove None values, empty dicts, and empty lists."""
        if isinstance(value, dict):
            cleaned: dict[str, Any] = {}
            for k, v in value.items():
                pruned = cls.prune_empty(v)
                if not cls._is_empty_container(pruned):
                    cleaned[k] = pruned
            return cleaned
        if isinstance(value, list):
            cleaned_list: list[Any] = []
            for item in value:
                pruned = cls.prune_empty(item)
                if not cls._is_empty_container(pruned):
                    cleaned_list.append(pruned)
            return cleaned_list
        return cls.deep_clone(value)

    @staticmethod
    def to_yaml(config_dict: dict[str, Any]) -> str:
        return yaml.safe_dump(config_dict, sort_keys=False, allow_unicode=True)
