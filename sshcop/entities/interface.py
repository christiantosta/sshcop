##
# @file sshcop/entities/interface.py
# @brief Network interface name and pattern entity for SSHCop policies and preference profiles.
#
# SPDX-FileCopyrightText: 2026 Christian Tosta
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import fnmatch
from collections.abc import Iterable


class InterfaceEntity:
    """Network interface selector used in inbound/outbound rules and prefer profiles.

    In the SSHCop context, an interface represents a local network device name
    or glob pattern (such as ``eno2``, ``enp3s0``, ``wg0``, or ``tailscale0``)
    used to constrain inbound/outbound policy rules or bind address preference
    profiles to egress/ingress interfaces.
    """

    def __init__(self, patterns: Iterable[str] | None = None) -> None:
        self.patterns: list[str] = [
            str(p).strip() for p in (patterns or ()) if isinstance(p, str) and p.strip()
        ]

    def matches(self, interface_name: str | None) -> bool:
        if not interface_name or not isinstance(interface_name, str):
            return False
        iface = interface_name.strip()
        if not iface:
            return False

        for pat in self.patterns:
            if "*" in pat or "?" in pat or "[" in pat:
                if fnmatch.fnmatchcase(iface, pat):
                    return True
            elif iface == pat:
                return True
        return False
