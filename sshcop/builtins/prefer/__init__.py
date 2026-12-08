##
# @file sshcop/builtins/prefer/__init__.py
# @brief Default address-family and network preference profiles.
#
# SPDX-FileCopyrightText: 2026 Christian Tosta
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

from sshcop.builtins.prefer.default import DEFAULT_PREFER
from sshcop.builtins.prefer.tailscale import TAILSCALE_PREFER

BUILTIN_PREFER_PROFILES: dict[str, dict[str, list[str]]] = {
    "default": DEFAULT_PREFER,
    "tailscale": TAILSCALE_PREFER,
}

__all__ = ["BUILTIN_PREFER_PROFILES", "DEFAULT_PREFER", "TAILSCALE_PREFER"]
