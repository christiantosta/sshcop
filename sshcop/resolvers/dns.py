##
# @file sshcop/resolvers/dns.py
# @brief DNS resolution, candidate sorting by preference profile, and optional FCrDNS check.
#
# SPDX-FileCopyrightText: 2026 Christian Tosta
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Iterable, Mapping
from typing import Any, Literal, overload

from sshcop.builtins import ALWAYS_BLOCKED_TOKENS
from sshcop.entities import EndpointEntity, HostEntity, IpTokenMatcher
from sshcop.resolvers.endpoint import EndpointResolver
from sshcop.resolvers.prefer import PreferProfileResolver

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
ScoredIP = tuple[int, IPAddress, str]
DiscardedIP = tuple[IPAddress, str]


class DnsResolver:
    """Resolves hostnames/endpoints, sorts IPs by preference, and checks FCrDNS when enabled."""

    def __init__(
        self,
        matcher: IpTokenMatcher,
        prefer_resolver: PreferProfileResolver | None = None,
        endpoints: Mapping[str, Any] | None = None,
        endpoint_resolver: EndpointResolver | None = None,
    ) -> None:
        self.matcher: IpTokenMatcher = matcher
        self.prefer_resolver: PreferProfileResolver = (
            prefer_resolver or PreferProfileResolver()
        )
        self.endpoint_resolver: EndpointResolver = endpoint_resolver or EndpointResolver(
            endpoints=endpoints
        )
        self.endpoints: dict[str, EndpointEntity] = self.endpoint_resolver.endpoints

    def get_endpoint(self, hostname: str) -> EndpointEntity | None:
        return self.endpoint_resolver.get_endpoint(hostname)

    @staticmethod
    def _expand_rules(rules: Iterable[str] | None) -> tuple[list[str], list[str]]:
        expanded: list[str] = []
        for r in rules or ():
            if not isinstance(r, str):
                continue
            item = r.strip()
            if not item:
                continue
            if item == "ipv6_only":
                expanded.extend(["ipv6", "!ipv4"])
            elif item == "ipv4_only":
                expanded.extend(["ipv4", "!ipv6"])
            else:
                expanded.append(item)

        deny_tokens: list[str] = list(ALWAYS_BLOCKED_TOKENS)
        for item in expanded:
            if item.startswith("!") and item[1:] not in deny_tokens:
                deny_tokens.append(item[1:])

        allow_tokens = [item for item in expanded if not item.startswith("!")]
        return allow_tokens, deny_tokens

    def _collect_candidate_ips(self, target: str) -> set[IPAddress]:
        raw_ip_set: set[IPAddress] = set()
        ep = self.get_endpoint(target)
        if ep:
            raw_ip_set.update(ep.addresses)

        should_query_dns = self.endpoint_resolver.uses_dns(target) if ep else True
        if not should_query_dns:
            return raw_ip_set

        try:
            infos = socket.getaddrinfo(
                target, None, socket.AF_UNSPEC, socket.SOCK_STREAM
            )
            for info in infos:
                raw_ip_set.add(ipaddress.ip_address(info[4][0]))
        except (socket.gaierror, UnicodeError, ValueError):
            pass
        return raw_ip_set

    def _score_ip(self, ip_obj: IPAddress) -> ScoredIP | DiscardedIP:
        rules = self.prefer_resolver.rules_for_ip(ip_obj)
        allow_tokens, deny_tokens = self._expand_rules(rules)

        matched_deny = next(
            (dt for dt in deny_tokens if self.matcher.matches_token(ip_obj, dt)),
            None,
        )
        if matched_deny:
            return (ip_obj, f"!{matched_deny}")

        score = len(allow_tokens)
        matched_rule = "default"
        for idx, at in enumerate(allow_tokens):
            if self.matcher.matches_token(ip_obj, at):
                score = idx
                matched_rule = at
                break
        return (score, ip_obj, matched_rule)

    @overload
    def resolve_and_sort(
        self,
        hostname: str | None,
        return_details: Literal[False] = False,
    ) -> list[IPAddress]: ...

    @overload
    def resolve_and_sort(
        self,
        hostname: str | None,
        return_details: Literal[True],
    ) -> tuple[list[ScoredIP], list[DiscardedIP]]: ...

    def resolve_and_sort(
        self,
        hostname: str | None,
        return_details: bool = False,
    ) -> list[IPAddress] | tuple[list[ScoredIP], list[DiscardedIP]]:
        target = str(hostname).strip() if hostname is not None else ""
        if not target:
            return ([], []) if return_details else []

        raw_ip_set = self._collect_candidate_ips(target)
        if not raw_ip_set:
            return ([], []) if return_details else []

        valid_ips: list[ScoredIP] = []
        discarded_ips: list[DiscardedIP] = []
        for ip_obj in raw_ip_set:
            outcome = self._score_ip(ip_obj)
            if len(outcome) == 2:
                discarded_ips.append(outcome)
            else:
                valid_ips.append(outcome)

        valid_ips.sort(key=lambda item: item[0])
        if return_details:
            return valid_ips, discarded_ips
        return [item[1] for item in valid_ips]

    def verify_fcrdns(
        self,
        ip_obj: IPAddress,
        hosts: Iterable[str] | None,
        enabled: bool = False,
    ) -> bool:
        """Verify forward-confirmed reverse DNS only when explicitly enabled."""
        if not enabled:
            return True

        host_entity = HostEntity(patterns=hosts, require_fcrdns=True)
        if not host_entity.patterns:
            return False

        wildcard_patterns = [p for p in host_entity.patterns if "*" in p]
        exact_patterns = [p for p in host_entity.patterns if "*" not in p]

        for h in exact_patterns:
            if ip_obj in self.resolve_and_sort(h):
                return True

        if not wildcard_patterns:
            return False

        try:
            ptr_raw, _, _ = socket.gethostbyaddr(str(ip_obj))
            ptr_name = ptr_raw.rstrip(".").lower()
            if HostEntity(
                patterns=wildcard_patterns
            ).matches_name(ptr_name) and ip_obj in self.resolve_and_sort(ptr_name):
                return True
        except (socket.herror, socket.gaierror, OSError):
            pass

        return False
