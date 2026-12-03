# -*- coding: utf-8 -*-
## @file resolver.py
#  @brief DNS resolution, static endpoint merging, FCrDNS verification, GeoIP lookup, and IP priority sorting.
#
#  SPDX-FileCopyrightText: 2026 Christian Tosta
#  SPDX-License-Identifier: GPL-3.0-only

import socket
import ipaddress
import geoip2.database
from sshcop.networks import ALWAYS_BLOCKED_TOKENS

GEOIP_DB_PATH = "/usr/share/GeoIP/GeoLite2-Country.mmdb"


class HostResolver:
    def __init__(self, matcher, prefer_rules=None, endpoints=None, geoip_db=GEOIP_DB_PATH):
        self.matcher = matcher
        self.prefer_rules = prefer_rules or ["ipv6", "ipv4"]
        self.endpoints = {
            k.rstrip(".").lower().strip(): v
            for k, v in (endpoints or {}).items()
            if isinstance(k, str) and isinstance(v, dict)
        }
        self.geoip_db = geoip_db

    def get_endpoint_config(self, hostname):
        clean = hostname.rstrip(".").lower().strip()
        return self.endpoints.get(clean, {})

    def _expand_prefer_rules(self):
        rules = [self.prefer_rules] if isinstance(self.prefer_rules, str) else self.prefer_rules
        expanded = []
        for r in rules:
            if not isinstance(r, str):
                continue
            r_clean = r.strip()
            if r_clean == "ipv6_only":
                expanded.extend(["ipv6", "!ipv4"])
            elif r_clean == "ipv4_only":
                expanded.extend(["ipv4", "!ipv6"])
            else:
                expanded.append(r_clean)

        deny_tokens = list(ALWAYS_BLOCKED_TOKENS)
        for r in expanded:
            if r.startswith("!") and r[1:] not in deny_tokens:
                deny_tokens.append(r[1:])

        allow_tokens = [r for r in expanded if not r.startswith("!")]
        return allow_tokens, deny_tokens

    def resolve_and_sort(self, hostname, return_details=False):
        hostname = str(hostname).strip()
        if not hostname:
            return ([], []) if return_details else []

        allow_tokens, deny_tokens = self._expand_prefer_rules()
        raw_ip_set = set()

        # 1. Load static/VPN addresses defined in endpoints (if any)
        ep_cfg = self.get_endpoint_config(hostname)
        for addr in (ep_cfg.get("addresses") or []):
            try:
                raw_ip_set.add(ipaddress.ip_address(str(addr).strip()))
            except ValueError:
                continue

        # 2. Resolve DNS addresses
        try:
            infos = socket.getaddrinfo(hostname, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
            for info in infos:
                raw_ip_set.add(ipaddress.ip_address(info[4][0]))
        except (socket.gaierror, UnicodeError, ValueError):
            pass

        if not raw_ip_set:
            return ([], []) if return_details else []

        valid_ips = []
        discarded_ips = []

        for ip_obj in raw_ip_set:
            matched_deny = next(
                (dt for dt in deny_tokens if self.matcher.matches_token(ip_obj, dt)),
                None
            )
            if matched_deny:
                discarded_ips.append((ip_obj, f"!{matched_deny}"))
                continue

            score = len(allow_tokens)
            matched_rule = "default"
            for idx, at in enumerate(allow_tokens):
                if self.matcher.matches_token(ip_obj, at):
                    score = idx
                    matched_rule = at
                    break

            valid_ips.append((score, ip_obj, matched_rule))

        valid_ips.sort(key=lambda item: item[0])

        if return_details:
            return valid_ips, discarded_ips
        return [item[1] for item in valid_ips]

    def verify_fcrdns(self, ip_obj, hosts):
        for h in (hosts or []):
            if not isinstance(h, str):
                continue
            h_clean = h.rstrip(".").lower().strip()
            if not h_clean:
                continue

            if h_clean.startswith("."):
                try:
                    ptr_raw, _, _ = socket.gethostbyaddr(str(ip_obj))
                    ptr_name = ptr_raw.rstrip(".").lower()
                    base_domain = h_clean.lstrip(".")
                    if ptr_name.endswith(h_clean) or ptr_name == base_domain:
                        if ip_obj in self.resolve_and_sort(ptr_name):
                            return True
                except (socket.herror, socket.gaierror):
                    continue
            else:
                if ip_obj in self.resolve_and_sort(h_clean):
                    return True
        return False

    def check_geoip(self, ip_obj, allowed_countries):
        if not allowed_countries:
            return True
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local:
            return True
        try:
            with geoip2.database.Reader(self.geoip_db) as reader:
                response = reader.country(str(ip_obj))
                iso = (response.country.iso_code or "").lower()
                return iso in [str(c).lower().strip() for c in allowed_countries]
        except Exception:
            return False
