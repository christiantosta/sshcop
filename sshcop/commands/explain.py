# -*- coding: utf-8 -*-
## @file commands/explain.py
#  @brief Diagnostic route and policy auditor for sshcop (--explain).
#
#  SPDX-FileCopyrightText: 2026 Christian Tosta
#  SPDX-License-Identifier: GPL-3.0-only

from sshcop import _


class HostExplainer:
    def __init__(self, inbound_policy, outbound_proxy, resolver):
        self.inbound_policy = inbound_policy
        self.outbound_proxy = outbound_proxy
        self.resolver = resolver

    def explain(self, target_host):
        valid, discarded = self.resolver.resolve_and_sort(target_host, return_details=True)
        ep_cfg = self.resolver.get_endpoint_config(target_host)

        print(_("=== sshcop analysis for: {host} ===").format(host=target_host))
        if ep_cfg.get("jump"):
            print("  " + _("Jump Bastion: {jump}").format(jump=ep_cfg["jump"]))

        print("\n" + _("[Candidates Sorted by Priority]"))
        if not valid:
            print("  " + _("(No valid IP found)"))
        for idx, (_score, ip_obj, rule) in enumerate(valid, 1):
            in_status = _("ALLOWED") if self.inbound_policy.is_network_allowed(ip_obj) else _("DENIED")
            out_status = _("ALLOWED") if self.outbound_proxy.is_ip_authorized(target_host, ip_obj) else _("DENIED")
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
