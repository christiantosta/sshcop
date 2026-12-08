##
# @file sshcop/__init__.py
# @brief Top-level package initialization, prefix path resolution, and i18n setup for sshcop.
#
# SPDX-FileCopyrightText: 2026 Christian Tosta
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import gettext
import locale
import os
import sys
import sysconfig
from collections.abc import Callable
from pathlib import Path

__version__ = "2.1.0"

DOMAIN = "sshcop"
_PKG_DIR: Path = Path(__file__).resolve().parent
_REPO_ROOT: Path = _PKG_DIR.parent


def _resolve_repo_schema_path() -> str | None:
    for candidate in (
        _REPO_ROOT / "schemas" / "config.schema.json",
        _PKG_DIR / "schemas" / "config.schema.json",
    ):
        if candidate.is_file():
            return str(candidate)
    return None


def _candidate_prefixes() -> list[Path]:
    prefixes: list[Path] = []
    for raw in (
        sys.prefix,
        getattr(sys, "base_prefix", None),
        sysconfig.get_path("data"),
        sysconfig.get_config_var("prefix"),
    ):
        if raw:
            p = Path(raw)
            if p not in prefixes:
                prefixes.append(p)
    return prefixes


def resolve_schema_path() -> str:
    env_path = os.environ.get("SSHCOP_SCHEMA_PATH")
    if env_path:
        return env_path

    repo_schema = _resolve_repo_schema_path()
    if repo_schema:
        return repo_schema

    for prefix in _candidate_prefixes():
        for rel in (
            Path("share") / "sshcop" / "schemas" / "config.schema.json",
            Path("share") / DOMAIN / "schemas" / "config.schema.json",
        ):
            candidate = prefix / rel
            if candidate.is_file():
                return str(candidate)

    usr_share = Path("/usr/share/sshcop/schemas/config.schema.json")
    if usr_share.is_file():
        return str(usr_share)

    return str(Path(sys.prefix) / "share" / DOMAIN / "schemas" / "config.schema.json")


def _resolve_locale_dir() -> str:
    env_dir = os.environ.get("SSHCOP_LOCALEDIR")
    if env_dir:
        return env_dir

    repo_locale = _REPO_ROOT / "po" / "locale"
    if repo_locale.is_dir():
        return str(repo_locale)

    for prefix in _candidate_prefixes():
        candidate = prefix / "share" / "locale"
        if candidate.is_dir():
            return str(candidate)

    return str(Path(sys.prefix) / "share" / "locale")


def _init_translations() -> Callable[[str], str]:
    localedir = _resolve_locale_dir()

    try:
        locale.setlocale(locale.LC_ALL, "")
    except locale.Error:
        pass

    try:
        trans = gettext.translation(DOMAIN, localedir=localedir, fallback=True)
        return trans.gettext
    except (OSError, ValueError):
        return lambda msg: msg


SCHEMA_PATH: str = resolve_schema_path()
LOCALE_DIR: str = _resolve_locale_dir()
SYSTEM_CONFIG_DIR: str = os.environ.get("SSHCOP_SYSCONFDIR") or str(
    Path(os.sep) / "etc" / DOMAIN
)
_: Callable[[str], str] = _init_translations()

__all__ = [
    "DOMAIN",
    "LOCALE_DIR",
    "SCHEMA_PATH",
    "SYSTEM_CONFIG_DIR",
    "_",
    "__version__",
    "resolve_schema_path",
]
