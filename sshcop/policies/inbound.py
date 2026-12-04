# -*- coding: utf-8 -*-
## @file policies/inbound.py
#  @brief Inbound access policy evaluator (network, GeoIP, FCrDNS, and PAM user/group rules).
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
        self.rules = config.allow_in
        self.matcher = matcher
        self.resolver = resolver
        self.audit = logger or AuditLogger()

    def _emit(self, allowed, message, quiet=False):
        if not _is_interactive_tty(quiet):
            return
        stream = sys.stdout if allowed else sys.stderr
        print(message, file=stream)

    def is_network_allowed(self, ip_obj):
        if ip_obj.is_loopback:
            return True
        if ip_obj.is_multicast or ip_obj.is_unspecified:
            return False
        if not self.resolver.check_geoip(ip_obj, self.rules.get("geoip")):
            return False
        if self.matcher.matches_any(ip_obj, self.rules.get("ranges")):
            return True
        if self.resolver.verify_fcrdns(ip_obj, self.rules.get("hosts")):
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

    def is_user_allowed(self, username):
        if not username:
            return True

        try:
            pw = pwd.getpwnam(username)
        except KeyError:
            return False

        user_groups = self._get_user_groups(username, pw.pw_gid)
        is_admin = bool(user_groups & ADMIN_GROUPS)
        user_rules = [str(u).strip() for u in (self.rules.get("users") or []) if str(u).strip()]

        for rule in user_rules:
            if rule.startswith("!@"):
                if rule[2:] in user_groups and not is_admin:
                    return False
            elif rule.startswith("!"):
                if rule[1:] == username and not is_admin:
                    return False

        if is_admin:
            return True

        allow_rules = [r for r in user_rules if not r.startswith("!")]
        if allow_rules:
            for rule in allow_rules:
                if rule.startswith("@") and rule[1:] in user_groups:
                    return True
                if rule == username:
                    return True
            return False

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
