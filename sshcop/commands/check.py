# -*- coding: utf-8 -*-
## @file commands/check.py
#  @brief Configuration syntax, CIDR, token, and GeoIP validator (--check).
#
#  SPDX-FileCopyrightText: 2026 Christian Tosta
#  SPDX-License-Identifier: GPL-3.0-only

import os
import ipaddress
from sshcop import _
from sshcop.networks import BUILTIN_NETWORKS
from sshcop.policies.outbound import SAFE_HOST_RE
from sshcop.resolver import GEOIP_DB_PATH

VALID_TOKENS = set(BUILTIN_NETWORKS.keys()) | {"ipv4", "ipv6", "ipv4_only", "ipv6_only", "special"}


class ConfigChecker:
    def __init__(self, config, matcher):
        self.config = config
        self.matcher = matcher
        self.errors = []

    def _is_valid_token_or_cidr(self, token):
        if not isinstance(token, str) or not token.strip():
            return False
        t = token.lower().strip()
        if t in VALID_TOKENS or t in self.matcher.custom_lists:
            return True
        try:
            ipaddress.ip_network(t, strict=False)
            return True
        except ValueError:
            return False

    @staticmethod
    def _is_valid_hostname(host, allow_wildcard=False):
        if not isinstance(host, str):
            return False
        h = host.strip()
        if not h or h.startswith("-"):
            return False
        if allow_wildcard and h.startswith("."):
            h = h[1:]
        return bool(SAFE_HOST_RE.match(h))

    def validate(self):
        # 1. Validate custom lists
        for name, cidrs in self.config.lists.items():
            if not isinstance(cidrs, list):
                self.errors.append(_("lists.{name}: must be a list of CIDRs.").format(name=name))
                continue
            for cidr in cidrs:
                try:
                    ipaddress.ip_network(str(cidr).strip(), strict=False)
                except ValueError:
                    self.errors.append(
                        _("lists.{name}: invalid CIDR '{cidr}'.").format(name=name, cidr=cidr)
                    )

        # 2. Validate endpoints
        for host, ep in self.config.endpoints.items():
            if not isinstance(ep, dict):
                self.errors.append(_("endpoints.{host}: must be a mapping.").format(host=host))
                continue
            if not self._is_valid_hostname(host, allow_wildcard=False):
                self.errors.append(_("endpoints.{host}: invalid endpoint hostname.").format(host=host))
            for addr in (ep.get("addresses") or []):
                try:
                    ipaddress.ip_address(str(addr).strip())
                except ValueError:
                    self.errors.append(
                        _("endpoints.{host}: invalid IP address '{addr}'.").format(host=host, addr=addr)
                    )
            jump = ep.get("jump")
            if jump is not None and not self._is_valid_hostname(jump, allow_wildcard=False):
                self.errors.append(
                    _("endpoints.{host}: invalid jump host '{jump}'.").format(host=host, jump=jump)
                )

        # 3. Validate prefer rules
        prefer_list = [self.config.prefer] if isinstance(self.config.prefer, str) else self.config.prefer
        for rule in prefer_list:
            if not isinstance(rule, str):
                self.errors.append(_("prefer: rule '{rule}' must be a string.").format(rule=rule))
                continue
            clean_token = rule[1:] if rule.startswith("!") else rule
            if not self._is_valid_token_or_cidr(clean_token):
                self.errors.append(_("prefer: unknown token or invalid CIDR '{rule}'.").format(rule=rule))

        # 4. Validate allow-in and allow-out rules
        geoip_used = False
        for section_name, section in (("allow-in", self.config.allow_in), ("allow-out", self.config.allow_out)):
            for rng in (section.get("ranges") or []):
                if not self._is_valid_token_or_cidr(rng):
                    self.errors.append(
                        _("{sec}.ranges: unknown token or invalid CIDR '{rng}'.").format(sec=section_name, rng=rng)
                    )
            for h in (section.get("hosts") or []):
                if not self._is_valid_hostname(h, allow_wildcard=True):
                    self.errors.append(
                        _("{sec}.hosts: invalid hostname '{h}'.").format(sec=section_name, h=h)
                    )
            if section.get("geoip"):
                geoip_used = True

        users = self.config.allow_in.get("users")
        if users is not None:
            if not isinstance(users, list):
                self.errors.append(_("allow-in.users: must be a list of users or @groups."))
            else:
                for u in users:
                    if not isinstance(u, str) or not u.strip():
                        self.errors.append(_("allow-in.users: invalid entry '{u}'.").format(u=u))

        if geoip_used and not os.path.isfile(GEOIP_DB_PATH):
            self.errors.append(
                _("GeoIP filtering is enabled, but database '{db}' was not found.").format(db=GEOIP_DB_PATH)
            )

        return len(self.errors) == 0

    def run(self):
        print(_("Loaded configuration files:"))
        for fpath in self.config.loaded_files:
            print(f"  - {fpath}")

        if self.validate():
            print(_("Configuration syntax and policies: OK"))
            return 0

        print("\n" + _("[Configuration Errors]"))
        for err in self.errors:
            print(f"  - {err}")
        return 1
