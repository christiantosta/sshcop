##
# @file sshcop/config/parser.py
# @brief Normalization, pruning, and effective default assembly for SSHCop config.
#
# SPDX-FileCopyrightText: 2026 Christian Tosta
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import logging
import os
import stat
from pathlib import Path
from typing import Any

from sshcop import _
from sshcop.config.base import BaseConfigHandler
from sshcop.entities.range import RangeEntity
from sshcop.entities.user import UserEntity
from sshcop.resolvers import EndpointResolver, PreferProfileResolver


class ConfigParser(BaseConfigHandler):
    """Normalizes and prunes SSHCop configuration structures."""

    def __init__(
        self,
        schema_path: str | os.PathLike[str] | None = None,
        audit: Any = None,
    ) -> None:
        super().__init__(schema_path=schema_path)
        self.audit = audit

    def _warn(self, message: str) -> None:
        if self.audit and hasattr(self.audit, "warning"):
            self.audit.warning(message)
        else:
            logging.getLogger("sshcop.config").warning(message)

    @staticmethod
    def _validate_geoip_db_path(geoip_db: Any) -> None:
        if geoip_db is None:
            return
        if not isinstance(geoip_db, (str, os.PathLike)):
            raise TypeError(_("Invalid 'geoip_db' path type"))
        raw_path = os.fspath(geoip_db) if isinstance(geoip_db, os.PathLike) else geoip_db
        cleaned = raw_path.strip()
        if not cleaned:
            return
        db_file = Path(cleaned).expanduser()
        if db_file.is_symlink():
            raise ValueError(
                _(
                    "Refusing symlink for GeoIP database: '{path}'"
                ).format(path=cleaned)
            )
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        try:
            fd = os.open(db_file, flags)
        except OSError as exc:
            raise ValueError(
                _(
                    "Configured GeoIP database does not exist or is not accessible: '{path}'"
                ).format(path=cleaned)
            ) from exc
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(
                    _(
                        "Configured GeoIP database does not exist or is not a file: '{path}'"
                    ).format(path=cleaned)
                )
            if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                raise ValueError(
                    _(
                        "Refusing group/world-writable GeoIP database: '{path}'"
                    ).format(path=cleaned)
                )
        finally:
            os.close(fd)

    @staticmethod
    def _apply_policy_defaults(target: dict[str, Any]) -> None:
        if not target.get("prefer"):
            target["prefer"] = PreferProfileResolver.normalize_profiles(None)

        inbound = target.setdefault("inbound", {})
        if isinstance(inbound, dict):
            deny = inbound.setdefault("deny", {})
            if isinstance(deny, dict) and not deny.get("users"):
                deny["users"] = list(UserEntity.DEFAULT_DENY_ENTRIES)

            allow = inbound.setdefault("allow", {})
            if isinstance(allow, dict) and not allow.get("users"):
                allow["users"] = list(UserEntity.DEFAULT_ALLOW_ENTRIES)

        outbound = target.setdefault("outbound", {})
        if isinstance(outbound, dict) and not outbound.get("allow"):
            outbound["allow"] = list(RangeEntity.DEFAULT_OUTBOUND_ALLOW_ENTRIES)

    def parse(
        self, raw_config: dict[str, Any] | None, prune: bool = False
    ) -> dict[str, Any]:
        parsed = self.apply_none_defaults(raw_config or {})
        if not isinstance(parsed, dict):
            return parsed

        version_val = parsed.get("version")
        if self.is_future_version(version_val):
            self._warn(
                _(
                    "Configuration declares version {ver} (> 2), intended for a future release"
                ).format(ver=version_val)
            )

        sshd_cfg = parsed.get("sshd")
        target: dict[str, Any] = sshd_cfg if isinstance(sshd_cfg, dict) else parsed

        self._validate_geoip_db_path(target.get("geoip_db"))

        prefer_src = target.get("prefer") or parsed.get("prefer")
        if prefer_src:
            target["prefer"] = PreferProfileResolver.normalize_profiles(prefer_src)

        if "endpoints" in target and target["endpoints"] is not None:
            target["endpoints"] = EndpointResolver.normalize_endpoints(
                target["endpoints"]
            )

        if prune:
            parsed = self.prune_empty(parsed)
            sshd_cfg = parsed.get("sshd")
            target = sshd_cfg if isinstance(sshd_cfg, dict) else parsed

        self._apply_policy_defaults(target)
        return parsed
