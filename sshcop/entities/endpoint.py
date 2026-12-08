##
# @file sshcop/entities/endpoint.py
# @brief Structured SSH endpoint entity (static addresses, jump bastion, pinned host keys).
#
# SPDX-FileCopyrightText: 2026 Christian Tosta
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import ipaddress
from collections.abc import Iterable


class EndpointEntity:
    """Structured SSH connection target used by ProxyCommand (-o) and Match exec (-m).

    Unlike ``HostEntity`` (which is a textual host/IP pattern in policy rules),
    an ``EndpointEntity`` represents a concrete SSH target definition—combining
    static/VPN IP addresses, an optional bastion/jump host, and expected SSH host
    key fingerprints (``<algo>:SHA256:<digest>``) used when connecting or probing.
    """

    def __init__(
        self,
        name: str,
        addresses: Iterable[str] | None = None,
        jump_host: str | None = None,
        fingerprints: Iterable[str] | None = None,
    ) -> None:
        self.name: str = str(name).strip().rstrip(".").lower()
        parsed_addrs: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
        for addr in addresses or ():
            try:
                parsed_addrs.append(ipaddress.ip_address(str(addr).strip()))
            except ValueError:
                continue
        self.addresses: tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, ...] = tuple(
            parsed_addrs
        )

        jump_clean = str(jump_host).strip() if jump_host else ""
        self.jump_host: str | None = jump_clean or None

        self.fingerprints: tuple[str, ...] = tuple(
            str(fp).strip()
            for fp in (fingerprints or ())
            if isinstance(fp, str) and fp.strip()
        )

    def has_address(
        self, ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address
    ) -> bool:
        return ip_obj in self.addresses

    def matches_fingerprint(self, fingerprint: str | None) -> bool:
        if not fingerprint or not self.fingerprints:
            return False
        target = str(fingerprint).strip()
        return any(fp == target for fp in self.fingerprints)
