# -*- coding: utf-8 -*-
## @file policies/inbound.py
#  @brief Inbound access policy evaluator (interface, network, GeoIP, FCrDNS, and PAM user/group rules, v2).
#
#  SPDX-FileCopyrightText: 2026 Christian Tosta
#  SPDX-License-Identifier: GPL-3.0-only

import os
import sys
import pwd
import grp
import ipaddress
from sshcop import _
from sshcop.audit import AuditLogger

ADMIN_GROUPS = {"wheel", "adm"}
NOLOGIN_SHELLS = {"/sbin/nologin", "/usr/sbin/nologin", "/bin/false", "/usr/bin/false"}


def _is_interactive_tty(quiet=False):
    if quiet:
        return False
    if os.environ.get("PAM_RHOST") or os.environ.get("PAM_SERVICE"):
        return False
    return sys.stdout.isatty()


class InboundPolicy:
    def __init__(self, config, matcher, resolver, logger=None):
        self.deny_rules = config.inbound.get("deny") or {}
        self.allow_rules = config.inbound.get("allow") or {}
        self.matcher = matcher
        self.resolver = resolver
        self.audit = logger or AuditLogger()

    def _emit(self, allowed, message, quiet=False):
        if not _is_interactive_tty(quiet):
            return
        stream = sys.stdout if allowed else sys.stderr
        print(message, file=stream)

    def _matches_network_deny(self, ip_obj):
        if self.matcher.matches_network_names(ip_obj, self.deny_rules.get("networks")):
            return True
        if self.matcher.matches_any(ip_obj, self.deny_rules.get("ranges"), allow_rfc_tokens=True):
            return True
        deny_ifaces = self.deny_rules.get("interfaces")
        if deny_ifaces:
            ingress = self.matcher.iface_resolver.get_ingress_interface(ip_obj)
            if ingress and ingress in deny_ifaces:
                return True
        if self.resolver.matches_geoip_any(ip_obj, self.deny_rules.get("geoip")):
            return True
        if self.resolver.verify_fcrdns(ip_obj, self.deny_rules.get("hosts")):
            return True
        return False

    def is_network_allowed(self, ip_obj):
        if ip_obj.is_loopback:
            return True
        if ip_obj.is_multicast or ip_obj.is_unspecified:
            return False

        if self._matches_network_deny(ip_obj):
            return False

        allow_ifaces = self.allow_rules.get("interfaces")
        if allow_ifaces:
            ingress = self.matcher.iface_resolver.get_ingress_interface(ip_obj)
            if not ingress or ingress not in allow_ifaces:
                return False

        if not self.resolver.check_geoip(ip_obj, self.allow_rules.get("geoip")):
            return False

        if self.matcher.matches_network_names(ip_obj, self.allow_rules.get("networks")):
            return True
        if self.matcher.matches_any(ip_obj, self.allow_rules.get("ranges"), allow_rfc_tokens=False):
            return True
        if self.resolver.verify_fcrdns(ip_obj, self.allow_rules.get("hosts")):
            return True
        return False

    def _get_user_groups(self, username, primary_gid):
        groups = set()
        try:
            groups.add(grp.getgrgid(primary_gid).gr_name)
        except KeyError:
            pass
        for g in grp.getgrall():
            if username in g.gr_mem:
                groups.add(g.gr_name)
        return groups

    def _matches_user_entry(self, username, user_groups, raw_rule):
        rule = str(raw_rule).strip()
        if not rule:
            return False
        if rule.startswith("@"):
            return rule[1:] in user_groups
        return rule == username

    def is_user_allowed(self, username):
        if not username:
            return True

        try:
            pw = pwd.getpwnam(username)
        except KeyError:
            return False

        user_groups = self._get_user_groups(username, pw.pw_gid)
        is_admin = bool(user_groups & ADMIN_GROUPS)

        deny_users = [str(u).strip() for u in (self.deny_rules.get("users") or []) if str(u).strip()]
        allow_users = [str(u).strip() for u in (self.allow_rules.get("users") or []) if str(u).strip()]

        # Explicit deny rules (inbound.deny.users or legacy '!' prefix in inbound.allow.users)
        explicit_deny = list(deny_users) + [r[1:] for r in allow_users if r.startswith("!")]
        if not is_admin:
            for rule in explicit_deny:
                if self._matches_user_entry(username, user_groups, rule):
                    return False

        if is_admin:
            return True

        explicit_allow = [r for r in allow_users if not r.startswith("!")]
        if explicit_allow:
            return any(self._matches_user_entry(username, user_groups, r) for r in explicit_allow)

        if pw.pw_uid < 1000 or pw.pw_shell in NOLOGIN_SHELLS:
            return False

        return True

    def evaluate(self, rhost, ruser=None, quiet=False):
        try:
            ip_obj = ipaddress.ip_address(str(rhost).strip())
        except ValueError:
            self.audit.warning(f"INBOUND DENIED: invalid IP '{rhost}'")
            self._emit(
                False,
                _("DENIED: invalid IP '{ip}'").format(ip=rhost),
                quiet=quiet,
            )
            return False

        user_label = ruser or "unknown"
        if not self.is_network_allowed(ip_obj):
            self.audit.warning(
                f"INBOUND DENIED: {ip_obj} (user={user_label}) blocked by network policy"
            )
            self._emit(
                False,
                _("DENIED: {ip} (user={user}) - blocked by network policy").format(
                    ip=ip_obj, user=user_label
                ),
                quiet=quiet,
            )
            return False

        if ruser and not self.is_user_allowed(ruser):
            self.audit.warning(
                f"INBOUND DENIED: user '{ruser}' from {ip_obj} blocked by user policy"
            )
            self._emit(
                False,
                _("DENIED: {ip} (user={user}) - blocked by user policy").format(
                    ip=ip_obj, user=user_label
                ),
                quiet=quiet,
            )
            return False

        self.audit.info(f"INBOUND ALLOWED: {ip_obj} (user={user_label})")
        self._emit(
            True,
            _("ALLOWED: {ip} (user={user})").format(ip=ip_obj, user=user_label),
            quiet=quiet,
        )
        return True
