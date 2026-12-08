##
# @file sshcop/builtins/prefer/default.py
# @brief Default address selection preference profile.
#
# SPDX-FileCopyrightText: 2026 Christian Tosta
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

DEFAULT_PREFER: dict[str, list[str]] = {
    "interfaces": [],
    "rules": ["rfc4193", "rfc1918", "ipv6", "ipv4", "!rfc6598"],
}
