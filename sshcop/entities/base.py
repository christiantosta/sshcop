##
# @file sshcop/entities/base.py
# @brief Pure IP/CIDR and built-in token matching primitives shared by network entities.
#
# SPDX-FileCopyrightText: 2026 Christian Tosta
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import ipaddress
from collections.abc import Mapping, Sequence
from typing import Any

from sshcop.builtins import (
    BUILTIN_NETWORKS,
    DISALLOWED_ALLOW_TOKENS,
    SPECIAL_TOKENS,
)

IpAddr = ipaddress.IPv4Address | ipaddress.IPv6Address


class IpTokenMatcher:
    """Evaluates IP addresses against CIDRs, named network sets, and built-in tokens."""

    def __init__(
        self, custom_networks: Mapping[str, Sequence[str]] | None = None
    ) -> None:
        self.custom_networks: dict[
            str, tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]
        ] = {}
        for name, cidrs in (custom_networks or {}).items():
            if not isinstance(name, str) or not isinstance(cidrs, list):
                continue
            parsed: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
            for net_str in cidrs:
                try:
                    parsed.append(
                        ipaddress.ip_network(str(net_str).strip(), strict=False)
                    )
                except ValueError:
                    continue
            self.custom_networks[name.lower().strip()] = tuple(parsed)

    @staticmethod
    def is_disallowed_allow_token(token: Any) -> bool:
        if not isinstance(token, str):
            return False
        clean = token.strip().lstrip("!").lower()
        return clean in DISALLOWED_ALLOW_TOKENS

    def _matches_clean_token(self, ip_obj: IpAddr, clean: str) -> bool | None:
        if clean == "ipv6":
            return ip_obj.version == 6
        if clean == "ipv4":
            return ip_obj.version == 4
        if clean == "special":
            return any(
                self.matches_token(ip_obj, t, allow_rfc_tokens=True)
                for t in SPECIAL_TOKENS
            )
        if clean in self.custom_networks:
            return any(ip_obj in net for net in self.custom_networks[clean])
        if clean in BUILTIN_NETWORKS:
            return any(ip_obj in net for net in BUILTIN_NETWORKS[clean])
        try:
            return ip_obj in ipaddress.ip_network(clean, strict=False)
        except ValueError:
            return None

    def matches_token(
        self, ip_obj: IpAddr, token: Any, allow_rfc_tokens: bool = True
    ) -> bool:
        if not isinstance(token, str):
            return False
        raw = token.strip().lower()
        if not raw:
            return False

        negated = raw.startswith("!")
        clean = raw[1:] if negated else raw

        if not allow_rfc_tokens and clean in DISALLOWED_ALLOW_TOKENS:
            return False

        matched = self._matches_clean_token(ip_obj, clean)
        if matched is None:
            return False
        return (not matched) if negated else matched
