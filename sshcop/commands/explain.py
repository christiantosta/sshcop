##
# @file sshcop/commands/explain.py
# @brief Resolution and preference profile explanation command for sshcop CLI.
#
# SPDX-FileCopyrightText: 2026 Christian Tosta
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import ipaddress
import time
from collections.abc import Mapping
from types import SimpleNamespace
from typing import Any

from sshcop import _
from sshcop.entities import IpTokenMatcher
from sshcop.policies import OutboundProxy
from sshcop.resolvers import (
    DnsResolver,
    GeoIPResolver,
    InterfaceResolver,
    PreferProfileResolver,
)

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


class HostExplainer:
    """Explains DNS resolution, egress interfaces, active prefer profiles, and GeoIP."""

    def __init__(
        self,
        config_dict: Mapping[str, Any] | None,
        matcher: IpTokenMatcher | None = None,
        interface_resolver: InterfaceResolver | None = None,
        prefer_resolver: PreferProfileResolver | None = None,
        dns_resolver: DnsResolver | None = None,
        geoip_resolver: GeoIPResolver | None = None,
        require_fcrdns: bool = False,
    ) -> None:
        sshd_cfg = (config_dict or {}).get("sshd") or {}
        ns_cfg = SimpleNamespace(
            geoip_db=sshd_cfg.get("geoip_db"),
            networks=sshd_cfg.get("networks") or {},
            endpoints=sshd_cfg.get("endpoints") or {},
            inbound=sshd_cfg.get("inbound") or {},
            outbound=sshd_cfg.get("outbound") or {},
        )
        self.matcher = matcher or IpTokenMatcher(
            custom_networks=sshd_cfg.get("networks")
        )
        self.interface_resolver = interface_resolver or InterfaceResolver()
        self.prefer_resolver = prefer_resolver or PreferProfileResolver(
            profiles=sshd_cfg.get("prefer"),
            interface_resolver=self.interface_resolver,
        )
        self.dns_resolver = dns_resolver or DnsResolver(
            matcher=self.matcher,
            prefer_resolver=self.prefer_resolver,
            endpoints=sshd_cfg.get("endpoints"),
        )
        self.geoip_resolver = geoip_resolver or GeoIPResolver(
            db_path=sshd_cfg.get("geoip_db")
        )
        self.proxy = OutboundProxy(
            config=ns_cfg,
            matcher=self.matcher,
            resolver=self.dns_resolver,
            geoip_resolver=self.geoip_resolver,
            interface_resolver=self.interface_resolver,
            require_fcrdns=require_fcrdns,
        )

    def _format_candidate_line(
        self,
        prefix: str,
        ip_obj: IPAddress,
        extra_tag: str | None = None,
    ) -> str:
        parts = [prefix, str(ip_obj)]
        iface = self.interface_resolver.get_egress_interface(ip_obj)
        if iface:
            parts.append(f"via iface={iface}")
        if extra_tag:
            parts.append(extra_tag)
        country = self.geoip_resolver.lookup_country(ip_obj)
        if country:
            parts.append(f"geo={country.upper()}")
        return " ".join(parts)

    def _print_endpoint_details(self, target: str) -> None:
        ep = self.dns_resolver.get_endpoint(target)
        if not ep:
            return
        usedns_val = (
            "yes" if self.dns_resolver.endpoint_resolver.uses_dns(target) else "no"
        )
        fp_count = len(getattr(ep, "fingerprints", None) or [])
        print(_("  endpoint: {name}").format(name=ep.name))
        print(_("  usedns={usedns}").format(usedns=usedns_val))
        if getattr(ep, "jump_host", None):
            print(_("  jump={jump}").format(jump=ep.jump_host))
        if fp_count:
            print(_("  pins={pins}").format(pins=fp_count))

    def run(self, target: str, port: int = 22, quiet: bool = False) -> int:
        started_at = time.perf_counter()
        valid_ips, discarded_ips = self.dns_resolver.resolve_and_sort(
            target, return_details=True
        )

        if not valid_ips and not discarded_ips:
            if not quiet:
                print(_("No addresses resolved for '{target}'").format(target=target))
            return 1

        if not quiet:
            print(_("Target: {target}").format(target=target))
            self._print_endpoint_details(target)
            print()
            print(_("Candidates:"))

            for idx, (_score, ip_obj, matched_rule) in enumerate(valid_ips):
                prefix = "> ALLOW to" if idx == 0 else "  ALLOW to"
                rule_tag = (
                    f"rule={matched_rule}"
                    if matched_rule and matched_rule != "default"
                    else None
                )
                print(self._format_candidate_line(prefix, ip_obj, rule_tag))

            for ip_obj, reason in discarded_ips:
                reason_tag = f"reason={reason}" if reason else None
                print(self._format_candidate_line("  DISCARD", ip_obj, reason_tag))

            elapsed_ms = round((time.perf_counter() - started_at) * 1000)
            print()
            print(_("Query time:  {msec} msec").format(msec=elapsed_ms))

        return 0 if valid_ips else 1
