##
# @file sshcop/policies/inbound.py
# @brief Inbound SSH access policy evaluator (PAM / -i) for sshcop.
#
# SPDX-FileCopyrightText: 2026 Christian Tosta
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import grp
import ipaddress
import os
import pwd
import sys
from typing import Any

from sshcop import _
from sshcop.entities import UserEntity
from sshcop.policies.base import BasePolicy

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

ADMIN_GROUPS: tuple[str, ...] = ("wheel", "adm", "sudo")


def _default_group_member(username: str, group_name: str) -> bool:
    try:
        pw = pwd.getpwnam(username)
    except KeyError:
        return False
    try:
        gr = grp.getgrnam(group_name)
    except KeyError:
        return False
    return username in gr.gr_mem or pw.pw_gid == gr.gr_gid


class InboundPolicy(BasePolicy):
    """Evaluates incoming SSH connections against deny-before-allow inbound rules."""

    def __init__(
        self,
        config: Any,
        matcher: Any,
        resolver: Any = None,
        geoip_resolver: Any = None,
        interface_resolver: Any = None,
        logger: Any = None,
        require_fcrdns: bool = False,
    ) -> None:
        super().__init__(
            config=config,
            matcher=matcher,
            resolver=resolver,
            geoip_resolver=geoip_resolver,
            interface_resolver=interface_resolver,
            logger=logger,
            require_fcrdns=require_fcrdns,
        )
        inbound_cfg = getattr(config, "inbound", {}) or {}
        self.deny_cfg: dict[str, Any] = inbound_cfg.get("deny") or {}
        self.allow_cfg: dict[str, Any] = inbound_cfg.get("allow") or {}

    def _matches_network_deny(self, ip_obj: IPAddress) -> bool:
        iface_name = self.interface_resolver.get_ingress_interface(ip_obj)
        if self.matches_interface(iface_name, self.deny_cfg.get("interfaces")):
            return True
        if self.matches_ranges(
            ip_obj, self.deny_cfg.get("ranges"), allow_rfc_tokens=True
        ):
            return True
        if self.matches_named_networks(ip_obj, self.deny_cfg.get("networks")):
            return True
        if self.matches_host(ip_obj, self.deny_cfg.get("hosts")):
            return True
        return bool(self.matches_geoip_any(ip_obj, self.deny_cfg.get("geoip")))

    def _matches_network_allow(self, ip_obj: IPAddress) -> bool:
        allow_ifaces: list[str] = self.allow_cfg.get("interfaces") or []
        allow_geo: list[str] = self.allow_cfg.get("geoip") or []
        allow_nets: list[str] = self.allow_cfg.get("networks") or []
        allow_ranges: list[str] = self.allow_cfg.get("ranges") or []
        allow_hosts: list[str] = self.allow_cfg.get("hosts") or []

        if allow_ifaces:
            iface_name = self.interface_resolver.get_ingress_interface(ip_obj)
            if not self.matches_interface(iface_name, allow_ifaces):
                return False

        if not self.allows_geoip(ip_obj, allow_geo):
            return False

        has_source_selector = bool(allow_nets or allow_ranges or allow_hosts)
        if not has_source_selector:
            return bool(allow_ifaces or allow_geo)

        if self.matches_named_networks(ip_obj, allow_nets):
            return True
        if self.matches_ranges(ip_obj, allow_ranges, allow_rfc_tokens=False):
            return True
        return bool(self.matches_host(ip_obj, allow_hosts))

    def is_network_allowed(self, ip_obj: IPAddress) -> bool:
        if self._matches_network_deny(ip_obj):
            return False
        if ip_obj.is_loopback:
            return True
        return self._matches_network_allow(ip_obj)

    def _is_admin_user(self, username: str) -> bool:
        return any(
            _default_group_member(username, grp_name) for grp_name in ADMIN_GROUPS
        )

    def is_user_allowed(self, username: str) -> bool:
        if not username or not isinstance(username, str) or not username.strip():
            return False
        user = username.strip()

        deny_users: list[str] = self.deny_cfg.get("users") or []
        allow_users: list[str] = self.allow_cfg.get("users") or []

        # Deny rules apply unconditionally so explicit user denylists are never bypassed.
        if deny_users and UserEntity(
            deny_users, group_resolver=_default_group_member
        ).matches(user):
            return False

        if allow_users:
            return UserEntity(
                allow_users, group_resolver=_default_group_member
            ).matches(user)

        try:
            pw = pwd.getpwnam(user)
        except KeyError:
            return False

        if pw.pw_uid < 1000 and not self._is_admin_user(user):
            return False
        return pw.pw_shell not in ("/usr/sbin/nologin", "/sbin/nologin", "/bin/false")

    def _reject(
        self,
        audit_msg: str,
        cli_msg: str,
        quiet: bool,
    ) -> bool:
        self.audit.warning(audit_msg)
        if not quiet:
            sys.stderr.write(cli_msg)
        return False

    def _check_user_or_pam(self, ip_obj: IPAddress, ruser: str | None, quiet: bool) -> bool:
        if ruser is not None:
            if not self.is_user_allowed(ruser):
                return self._reject(
                    f"INBOUND DENIED: user '{ruser}' rejected from {ip_obj}",
                    _("INBOUND DENIED: user '{user}' not allowed\n").format(user=ruser),
                    quiet,
                )
            return True

        if os.environ.get("PAM_SERVICE"):
            self.audit.warning(
                f"INBOUND DENIED: missing user in PAM context from {ip_obj}"
            )
            return False

        self.audit.warning(
            f"INBOUND DENIED: missing user outside PAM context from {ip_obj}"
        )
        return False

    def evaluate(
        self,
        rhost: str,
        ruser: str | None = None,
        quiet: bool = False,
    ) -> bool:
        ip_obj = self.parse_ip(rhost)
        if ip_obj is None:
            return self._reject(
                f"INBOUND DENIED: invalid source IP '{rhost}' (user={ruser or '-'})",
                _("INBOUND DENIED: invalid source IP '{ip}'\n").format(ip=rhost),
                quiet,
            )

        if not self.is_network_allowed(ip_obj):
            return self._reject(
                f"INBOUND DENIED: network policy rejected {ip_obj} (user={ruser or '-'})",
                _("INBOUND DENIED: source {ip} not allowed\n").format(ip=ip_obj),
                quiet,
            )

        if not self._check_user_or_pam(ip_obj, ruser, quiet):
            return False

        self.audit.info(f"INBOUND ALLOWED: {ip_obj} (user={ruser or '-'})")
        return True
