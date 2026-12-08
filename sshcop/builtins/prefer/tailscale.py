##
# @file sshcop/builtins/prefer/tailscale.py
# @brief Address selection preference profile for Tailscale interfaces.
#
# SPDX-FileCopyrightText: 2026 Christian Tosta
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

TAILSCALE_PREFER: dict[str, list[str]] = {
    "interfaces": ["tailscale0"],
    "rules": ["rfc6598", "ipv6", "ipv4"],
}
