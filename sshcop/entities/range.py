##
# @file sshcop/entities/range.py
# @brief Direct CIDR and network token selector entity for SSHCop policies.
#
# SPDX-FileCopyrightText: 2026 Christian Tosta
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import ipaddress
from collections.abc import Iterable

from sshcop.entities.base import IpTokenMatcher


class RangeEntity:
    """Direct CIDR or built-in network token selector used in ``ranges`` rules.

    Unlike ``NetworkEntity`` (which names a reusable CIDR group), a range rule
    expresses inline address matchers—such as explicit CIDRs or tokens like
    ``rfc1918``, ``rfc6598``, ``ipv4``, ``ipv6``, or negations (``!token``)—
    subject to allow/deny restrictions.
    """

    DEFAULT_OUTBOUND_ALLOW_ENTRIES: tuple[str, ...] = ("0.0.0.0/0", "::/0")

    def __init__(
        self,
        entries: Iterable[str] | None = None,
        matcher: IpTokenMatcher | None = None,
    ) -> None:
        raw_entries = (
            self.DEFAULT_OUTBOUND_ALLOW_ENTRIES if entries is None else entries
        )
        self.entries: list[str] = [
            str(e).strip() for e in (raw_entries or ()) if str(e).strip()
        ]
        self.matcher: IpTokenMatcher = matcher or IpTokenMatcher()

    @classmethod
    def default_outbound_allow(
        cls, matcher: IpTokenMatcher | None = None
    ) -> RangeEntity:
        return cls(entries=cls.DEFAULT_OUTBOUND_ALLOW_ENTRIES, matcher=matcher)

    def matches(
        self,
        ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
        allow_rfc_tokens: bool = True,
    ) -> bool:
        return any(
            self.matcher.matches_token(ip_obj, entry, allow_rfc_tokens=allow_rfc_tokens)
            for entry in self.entries
        )
