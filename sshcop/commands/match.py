# -*- coding: utf-8 -*-
## @file commands/match.py
#  @brief Host reachability and SSH host key probe for OpenSSH Match exec (--match).
#
#  SPDX-FileCopyrightText: 2026 Christian Tosta
#  SPDX-License-Identifier: GPL-3.0-only

import os
import sys
import socket
from sshcop import _
from sshcop.audit import AuditLogger


def _is_interactive_tty(quiet=False):
    if quiet:
        return False
    if os.environ.get("PAM_RHOST") or os.environ.get("PAM_SERVICE"):
        return False
    return sys.stdout.isatty()


class HostMatcher:
    def __init__(self, outbound_proxy, resolver, logger=None):
        self.proxy = outbound_proxy
        self.resolver = resolver
        self.audit = logger or AuditLogger()

    def _emit(self, ok, message, quiet=False):
        if not _is_interactive_tty(quiet):
            return
        stream = sys.stdout if ok else sys.stderr
        print(message, file=stream)

    def probe(self, host_or_ip, expected_fp=None, port=22, quiet=False):
        try:
            host_or_ip = self.proxy.validate_hostname_syntax(host_or_ip)
            ep_cfg = self.resolver.get_endpoint_config(host_or_ip)
            jump_host = self.proxy._validate_jump_host(ep_cfg.get("jump"))
        except PermissionError as e:
            self.audit.warning(f"MATCH DENIED: {e}")
            self._emit(False, _("NO MATCH: {host} ({reason})").format(host=host_or_ip, reason=e), quiet=quiet)
            return False

        candidates = self.resolver.resolve_and_sort(host_or_ip)
        if not candidates:
            self._emit(
                False,
                _("NO MATCH: {host} (no valid IP resolved)").format(host=host_or_ip),
                quiet=quiet,
            )
            return False

        fps = [expected_fp] if expected_fp else ep_cfg.get("fingerprints")
        cyphers = ep_cfg.get("cyphers")
        any_authorized = False

        for ip_obj in candidates:
            if not self.proxy.is_ip_authorized(host_or_ip, ip_obj):
                continue

            any_authorized = True
            if jump_host:
                if self.proxy.verify_remote_key(
                    str(ip_obj), int(port), extra_fps=fps, extra_cyphers=cyphers, jump_host=jump_host
                ):
                    self._emit(
                        True,
                        _("MATCH: {host} -> {ip} (via {jump})").format(
                            host=host_or_ip, ip=ip_obj, jump=jump_host
                        ),
                        quiet=quiet,
                    )
                    return True
                continue

            try:
                sock = socket.create_connection((str(ip_obj), int(port)), timeout=1.0)
                sock.close()
                if self.proxy.verify_remote_key(str(ip_obj), int(port), extra_fps=fps, extra_cyphers=cyphers):
                    self._emit(
                        True,
                        _("MATCH: {host} -> {ip}").format(host=host_or_ip, ip=ip_obj),
                        quiet=quiet,
                    )
                    return True
            except (socket.timeout, OSError):
                continue

        reason = (
            _("unreachable or host key mismatch")
            if any_authorized
            else _("blocked by outbound policy")
        )
        self._emit(
            False,
            _("NO MATCH: {host} ({reason})").format(host=host_or_ip, reason=reason),
            quiet=quiet,
        )
        return False
