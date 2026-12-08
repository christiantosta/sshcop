##
# @file sshcop/builtins/__init__.py
# @brief Built-in network blocks and default address preference tables for sshcop.
#
# SPDX-FileCopyrightText: 2026 Christian Tosta
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

from sshcop.builtins.blocks import (
    ALWAYS_BLOCKED_TOKENS,
    BUILTIN_NETWORKS,
    DISALLOWED_ALLOW_TOKENS,
    SPECIAL_TOKENS,
)

__all__ = [
    "ALWAYS_BLOCKED_TOKENS",
    "BUILTIN_NETWORKS",
    "DISALLOWED_ALLOW_TOKENS",
    "SPECIAL_TOKENS",
]
