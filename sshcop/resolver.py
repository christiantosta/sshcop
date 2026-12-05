# -*- coding: utf-8 -*-
## @file resolver.py
#  @brief DNS resolution, static endpoint merging, per-interface sorting, FCrDNS, and GeoIP lookup (v2).
#
#  SPDX-FileCopyrightText: 2026 Christian Tosta
#  SPDX-License-Identifier: GPL-3.0-only

import os
import socket
import sysconfig
import ipaddress
import geoip2.database
from sshcop.networks import ALWAYS_BLOCKED_TOKENS, match_hostname

_DATA_PREFIX = sysconfig.get_path("data") or "/usr"
_DEFAULT_GEOIP_DB = os.path.join(_DATA_PREFIX, "share", "GeoIP", "GeoLite2-Country.mmdb")
if not os.path.isfile(_DEFAULT_GEOIP_DB):
    _DEFAULT_GEOIP_DB = os.path.join("/usr", "share", "GeoIP", "GeoLite2-Country.mmdb")

GEOIP_DB_PATH = os.environ.get("SSHCOP_GEOIP_DB") or _DEFAULT_GEOIP_DB


class HostResolver:
    def __init__(self, matcher, prefer_rules=None, endpoints=None, geoip_db=GEOIP_DB_PATH):
        self.matcher = matcher
        if isinstance(prefer_rules, dict):
            self.prefer_map = {str(k): list(v) for k, v in prefer_rules.items() if isinstance(v, list)}
            self.prefer_map.setdefault("default", ["ipv6", "ipv4"])
        elif isinstance(prefer_rules, list):
            self.prefer_map = {"default": list(prefer_rules)}
        else:
            self.prefer_map = {"default": ["ipv6", "ipv4"]}

        self._has_iface_prefer = any(k != "default" for k in self.prefer_map)
        self.endpoints = {
            k.rstrip(".").lower().strip(): v
            for k, v in (endpoints or {}).items()
            if isinstance(k, str) and isinstance(v, dict)
        }
        self.geoip_db = geoip_db

    def get_endpoint_config(self, hostname):
        clean = hostname.rstrip(".").lower().strip()
        return self.endpoints.get(clean, {})

    def _expand_rules_list(self, rules):
        expanded = []
        for r in rules or []:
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

    def _get_rules_for_ip(self, ip_obj):
        if self._has_iface_prefer:
            iface = self.matcher.iface_resolver.get_egress_interface(ip_obj)
            if iface and iface in self.prefer_map:
                return self._expand_rules_list(self.prefer_map[iface])
        return self._expand_rules_list(self.prefer_map.get("default", ["ipv6", "ipv4"]))

    def resolve_and_sort(self, hostname, return_details=False):
        hostname = str(hostname).strip()
        if not hostname:
            return ([], []) if return_details else []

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
            allow_tokens, deny_tokens = self._get_rules_for_ip(ip_obj)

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
        patterns = [h.strip() for h in (hosts or []) if isinstance(h, str) and h.strip()]
        if not patterns:
            return False

        wildcard_patterns = [p for p in patterns if "*" in p]
        exact_patterns = [p for p in patterns if "*" not in p]

        for h in exact_patterns:
            if ip_obj in self.resolve_and_sort(h.rstrip(".").lower()):
                return True

        if wildcard_patterns:
            try:
                ptr_raw, _, _ = socket.gethostbyaddr(str(ip_obj))
                ptr_name = ptr_raw.rstrip(".").lower()
                if match_hostname(ptr_name, wildcard_patterns):
                    if ip_obj in self.resolve_and_sort(ptr_name):
                        return True
            except (socket.herror, socket.gaierror):
                pass

        return False

    def lookup_geoip_country(self, ip_obj):
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local:
            return None
        try:
            with geoip2.database.Reader(self.geoip_db) as reader:
                response = reader.country(str(ip_obj))
                iso = (response.country.iso_code or "").lower()
                return iso or None
        except Exception:
            return None

    def matches_geoip_any(self, ip_obj, countries):
        if not countries:
            return False
        iso = self.lookup_geoip_country(ip_obj)
        if not iso:
            return False
        return iso in [str(c).lower().strip() for c in countries]

    def check_geoip(self, ip_obj, allowed_countries):
        if not allowed_countries:
            return True
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local:
            return True
        return self.matches_geoip_any(ip_obj, allowed_countries)
