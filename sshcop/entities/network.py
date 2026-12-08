##
# @file sshcop/entities/network.py
# @brief Named CIDR network group entity for SSHCop policies.
#
# SPDX-FileCopyrightText: 2026 Christian Tosta
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import ipaddress
from collections.abc import Iterable


class NetworkEntity:
    """Named collection of IPv4/IPv6 CIDR blocks under ``sshd.networks``.

    In the SSHCop context, a network is a reusable named subnet group (such as
    ``corp-lan`` or ``corp-vpn``) referenced by policy ``networks`` lists across
    inbound, outbound, and route preference rules.
    """

    def __init__(self, name: str, cidrs: Iterable[str] | None = None) -> None:
        self.name: str = str(name).strip().lower()
        parsed: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for cidr in cidrs or ():
            try:
                parsed.append(ipaddress.ip_network(str(cidr).strip(), strict=False))
            except ValueError:
                continue
        self.cidrs: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = tuple(
            parsed
        )

    def matches(
        self, ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address
    ) -> bool:
        return any(ip_obj in net for net in self.cidrs)
