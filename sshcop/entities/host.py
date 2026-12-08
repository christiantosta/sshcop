##
# @file sshcop/entities/host.py
# @brief Hostname wildcard, exact hostname, and literal IP matcher entity.
#
# SPDX-FileCopyrightText: 2026 Christian Tosta
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import fnmatch
import ipaddress
import re
from collections.abc import Iterable

HOSTNAME_GLOB_RE: re.Pattern[str] = re.compile(
    r"^(\*\.)?[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)


def is_valid_hostname_pattern(pattern: object) -> bool:
    if not isinstance(pattern, str):
        return False
    p = pattern.strip().rstrip(".")
    if not p or len(p) > 253 or p.startswith("."):
        return False
    return bool(HOSTNAME_GLOB_RE.match(p))


class HostEntity:
    """Textual hostname or literal IP selector used in inbound/outbound policy rules.

    In the SSHCop context, a host rule matches exact hostnames, OpenSSH-style
    wildcards (such as ``*.example.com``), or literal IP addresses. FCrDNS
    verification is intentionally optional and handled by ``resolvers/`` when
    requested, because hosts in SSH configs or policies may be internal aliases
    or semantic labels without symmetric forward/reverse DNS records.
    """

    def __init__(
        self, patterns: Iterable[str] | None = None, require_fcrdns: bool = False
    ) -> None:
        self.patterns: list[str] = [
            str(p).strip().rstrip(".").lower()
            for p in (patterns or ())
            if isinstance(p, str) and p.strip()
        ]
        self.require_fcrdns: bool = bool(require_fcrdns)

    def matches_name(self, hostname: str | None) -> bool:
        if not hostname or not isinstance(hostname, str) or not self.patterns:
            return False
        host = hostname.strip().rstrip(".").lower()
        if not host:
            return False

        for pat in self.patterns:
            if not pat:
                continue
            if pat.startswith("*."):
                suffix = pat[2:]
                if host == suffix or host.endswith("." + suffix):
                    return True
            elif "*" in pat:
                if fnmatch.fnmatchcase(host, pat):
                    return True
            elif host == pat:
                return True
        return False

    def matches_ip(
        self, ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None
    ) -> bool:
        if not ip_obj or not self.patterns:
            return False
        ip_str = str(ip_obj).strip().lower()
        for pat in self.patterns:
            try:
                if ipaddress.ip_address(pat) == ip_obj:
                    return True
            except ValueError:
                if pat == ip_str:
                    return True
        return False
