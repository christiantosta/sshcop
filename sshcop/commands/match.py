# -*- coding: utf-8 -*-
## @file commands/match.py
#  @brief Host reachability and SSH host key probe for OpenSSH Match exec (--match).
#
#  SPDX-FileCopyrightText: 2026 Christian Tosta
#  SPDX-License-Identifier: GPL-3.0-only

import socket
from sshcop.audit import AuditLogger


class HostMatcher:
    def __init__(self, outbound_proxy, resolver, logger=None):
        self.proxy = outbound_proxy
        self.resolver = resolver
        self.audit = logger or AuditLogger()

    def probe(self, host_or_ip, expected_fp=None, port=22):
        try:
            host_or_ip = self.proxy.validate_hostname_syntax(host_or_ip)
            ep_cfg = self.resolver.get_endpoint_config(host_or_ip)
            jump_host = self.proxy._validate_jump_host(ep_cfg.get("jump"))
        except PermissionError as e:
            self.audit.warning(f"MATCH DENIED: {e}")
            return False

        candidates = self.resolver.resolve_and_sort(host_or_ip)
        if not candidates:
            return False

        fps = [expected_fp] if expected_fp else ep_cfg.get("fingerprints")
        cyphers = ep_cfg.get("cyphers")

        for ip_obj in candidates:
            if not self.proxy.is_ip_authorized(host_or_ip, ip_obj):
                continue

            if jump_host:
                if self.proxy.verify_remote_key(
                    str(ip_obj), int(port), extra_fps=fps, extra_cyphers=cyphers, jump_host=jump_host
                ):
                    return True
                continue

            try:
                sock = socket.create_connection((str(ip_obj), int(port)), timeout=1.0)
                sock.close()
                if self.proxy.verify_remote_key(str(ip_obj), int(port), extra_fps=fps, extra_cyphers=cyphers):
                    return True
            except (socket.timeout, OSError):
                continue

        return False
