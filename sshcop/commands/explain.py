# -*- coding: utf-8 -*-
## @file commands/explain.py
#  @brief Diagnostic route and policy auditor for sshcop (--explain).
#
#  SPDX-FileCopyrightText: 2026 Christian Tosta
#  SPDX-License-Identifier: GPL-3.0-only

import os
import shutil
import subprocess
from sshcop import _


class HostExplainer:
    def __init__(self, inbound_policy, outbound_proxy, resolver):
        self.inbound_policy = inbound_policy
        self.outbound_proxy = outbound_proxy
        self.resolver = resolver

    def _resolve_via_ssh_config(self, target_host):
        try:
            clean_host = self.outbound_proxy.validate_hostname_syntax(target_host)
        except PermissionError:
            return None

        ssh_bin = shutil.which("ssh") or shutil.which("ssh", path=os.defpath)
        if not ssh_bin:
            return None

        try:
            res = subprocess.run(  # nosec B603
                [ssh_bin, "-G", "--", clean_host],
                capture_output=True,
                text=True,
                timeout=3.0,
                check=False,
            )
            if res.returncode != 0:
                return None

            resolved_hostname = None
            proxy_jump = None
            for line in res.stdout.splitlines():
                parts = line.strip().split(None, 1)
                if len(parts) != 2:
                    continue
                key, val = parts[0].lower(), parts[1].strip()
                if key == "hostname":
                    resolved_hostname = val
                elif key == "proxyjump" and val.lower() != "none":
                    proxy_jump = val

            if resolved_hostname and resolved_hostname != clean_host:
                return {"hostname": resolved_hostname, "proxyjump": proxy_jump}
        except (subprocess.TimeoutExpired, OSError):
            return None

        return None

    def explain(self, target_host):
        valid, discarded = self.resolver.resolve_and_sort(target_host, return_details=True)
        ep_cfg = self.resolver.get_endpoint_config(target_host)
        ssh_fallback = None
        eval_host = target_host

        if not valid and not discarded:
            ssh_fallback = self._resolve_via_ssh_config(target_host)
            if ssh_fallback:
                eval_host = ssh_fallback["hostname"]
                valid, discarded = self.resolver.resolve_and_sort(eval_host, return_details=True)

        print(_("=== sshcop analysis for: {host} ===").format(host=target_host))
        if ssh_fallback:
            print("  " + _("OpenSSH Config Fallback: {resolved}").format(resolved=eval_host))
            if ssh_fallback.get("proxyjump"):
                print("  " + _("OpenSSH ProxyJump: {jump}").format(jump=ssh_fallback["proxyjump"]))

        if ep_cfg.get("jump"):
            print("  " + _("Jump Bastion: {jump}").format(jump=ep_cfg["jump"]))

        print("\n" + _("[Candidates Sorted by Priority]"))
        if not valid:
            print("  " + _("(No valid IP found)"))
        for idx, (_score, ip_obj, rule) in enumerate(valid, 1):
            in_status = _("ALLOWED") if self.inbound_policy.is_network_allowed(ip_obj) else _("DENIED")
            out_status = _("ALLOWED") if self.outbound_proxy.is_ip_authorized(eval_host, ip_obj) else _("DENIED")
            print(
                "  "
                + _("{idx}. {ip:<26} | Prefer: {rule:<12} | Inbound: {in_st:<7} | Outbound: {out_st}").format(
                    idx=idx, ip=str(ip_obj), rule=rule, in_st=in_status, out_st=out_status
                )
            )

        if discarded:
            print("\n" + _("[Discarded by Mandatory/Negated Rules (!)]"))
            for ip_obj, rule in discarded:
                print(
                    "  " + _("- {ip:<26} | Reason: {rule}").format(ip=str(ip_obj), rule=rule)
                )
