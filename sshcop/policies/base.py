##
# @file sshcop/policies/base.py
# @brief Abstract base class for inbound and outbound SSH policy evaluators.
#
# SPDX-FileCopyrightText: 2026 Christian Tosta
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import ipaddress
import logging
from abc import ABC, abstractmethod
from collections.abc import Iterable
from typing import Any

from sshcop.entities import (
    HostEntity,
    InterfaceEntity,
    IpTokenMatcher,
    NetworkEntity,
    RangeEntity,
)
from sshcop.resolvers import DnsResolver, GeoIPResolver, InterfaceResolver

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


class BasePolicy(ABC):
    """Shared state and common network/host/GeoIP helpers for SSHCop policies."""

    def __init__(
        self,
        config: Any,
        matcher: IpTokenMatcher,
        resolver: DnsResolver | None = None,
        geoip_resolver: GeoIPResolver | None = None,
        interface_resolver: InterfaceResolver | None = None,
        logger: Any = None,
        require_fcrdns: bool = False,
    ) -> None:
        self.config: Any = config
        self.matcher: IpTokenMatcher = matcher
        self.interface_resolver: InterfaceResolver = (
            interface_resolver or InterfaceResolver()
        )
        self.resolver: DnsResolver = resolver or DnsResolver(matcher=matcher)
        self.geoip_resolver: GeoIPResolver = geoip_resolver or GeoIPResolver(
            db_path=getattr(config, "geoip_db", None)
        )
        self.audit: Any = logger or logging.getLogger("sshcop.policy")
        self.require_fcrdns: bool = bool(require_fcrdns)

        raw_networks = getattr(config, "networks", {}) or {}
        self.network_entities: dict[str, NetworkEntity] = {
            str(name).strip().lower(): NetworkEntity(name, cidrs)
            for name, cidrs in raw_networks.items()
            if isinstance(name, str)
        }

    @staticmethod
    def parse_ip(ip_str: str | None) -> IPAddress | None:
        if ip_str is None:
            return None
        try:
            return ipaddress.ip_address(str(ip_str).strip())
        except ValueError:
            return None

    def matches_named_networks(
        self, ip_obj: IPAddress, names: Iterable[str] | None
    ) -> bool:
        for name in names or ():
            ent = self.network_entities.get(str(name).strip().lower())
            if ent and ent.matches(ip_obj):
                return True
        return False

    def matches_interface(
        self, iface_name: str | None, patterns: Iterable[str] | None
    ) -> bool:
        if not patterns:
            return False
        return InterfaceEntity(patterns).matches(iface_name)

    def matches_ranges(
        self,
        ip_obj: IPAddress,
        entries: Iterable[str] | None,
        allow_rfc_tokens: bool = True,
    ) -> bool:
        if not entries:
            return False
        return RangeEntity(entries, matcher=self.matcher).matches(
            ip_obj, allow_rfc_tokens=allow_rfc_tokens
        )

    def matches_host(
        self,
        ip_obj: IPAddress,
        patterns: Iterable[str] | None,
        hostname: str | None = None,
    ) -> bool:
        if not patterns:
            return False
        host_ent = HostEntity(patterns, require_fcrdns=self.require_fcrdns)
        if hostname and host_ent.matches_name(hostname):
            return True
        if host_ent.matches_ip(ip_obj):
            return True
        return bool(
            self.require_fcrdns
            and self.resolver.verify_fcrdns(ip_obj, host_ent.patterns, enabled=True)
        )

    def matches_geoip_any(
        self, ip_obj: IPAddress, countries: Iterable[str] | None
    ) -> bool:
        if not countries:
            return False
        return self.geoip_resolver.matches_any(ip_obj, countries)

    def allows_geoip(
        self, ip_obj: IPAddress, allowed_countries: Iterable[str] | None
    ) -> bool:
        if not allowed_countries:
            return True
        return self.geoip_resolver.check_allowed(ip_obj, allowed_countries)

    @abstractmethod
    def evaluate(self, *args: Any, **kwargs: Any) -> Any:
        """Evaluate policy decision for the concrete policy direction."""
