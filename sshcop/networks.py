# -*- coding: utf-8 -*-
## @file networks.py
#  @brief Built-in IANA RFC special-purpose network definitions and IP token matcher.
#
#  SPDX-FileCopyrightText: 2026 Christian Tosta
#  SPDX-License-Identifier: GPL-3.0-only

import ipaddress

BUILTIN_NETWORKS = {
    # Unique Local Addresses (IPv6 ULA - RFC 4193)
    "rfc4193": (ipaddress.ip_network("fc00::/7"),),

    # Private-Use Networks (IPv4 LAN - RFC 1918)
    "rfc1918": (
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"),
    ),

    # Shared Address Space (CGNAT - RFC 6598)
    "rfc6598": (ipaddress.ip_network("100.64.0.0/10"),),

    # Loopback & Unspecified ("This network" / "This host" - RFC 1122 / RFC 4291)
    "loopback": (
        ipaddress.ip_network("0.0.0.0/8"),        # "This network" (RFC 791 / RFC 1122)
        ipaddress.ip_network("127.0.0.0/8"),      # IPv4 Loopback (RFC 1122)
        ipaddress.ip_network("::/128"),           # IPv6 Unspecified (RFC 4291)
        ipaddress.ip_network("::1/128"),          # IPv6 Loopback (RFC 4291)
    ),

    # Link-Local (RFC 3927 / RFC 4291)
    "link_local": (
        ipaddress.ip_network("169.254.0.0/16"),
        ipaddress.ip_network("fe80::/10"),
    ),

    # Multicast & Broadcast (RFC 5771 / RFC 4291 / RFC 8190)
    "multicast": (
        ipaddress.ip_network("224.0.0.0/4"),
        ipaddress.ip_network("255.255.255.255/32"),
        ipaddress.ip_network("ff00::/8"),
    ),

    # Documentation & Example Ranges (RFC 5737 / RFC 3849 / RFC 9637)
    "documentation": (
        ipaddress.ip_network("192.0.2.0/24"),     # TEST-NET-1
        ipaddress.ip_network("198.51.100.0/24"),  # TEST-NET-2
        ipaddress.ip_network("203.0.113.0/24"),   # TEST-NET-3
        ipaddress.ip_network("2001:db8::/32"),    # IPv6 Documentation (RFC 3849)
        ipaddress.ip_network("3fff::/20"),        # IPv6 Documentation (RFC 9637)
    ),

    # IPv4/IPv6 Transition, Translation & Tunneling Mechanisms
    "transition": (
        ipaddress.ip_network("192.0.0.0/29"),     # IPv4 Service Continuity Prefix (RFC 7335)
        ipaddress.ip_network("192.0.0.170/32"),   # NAT64/DNS64 Discovery (RFC 7050 / RFC 8880)
        ipaddress.ip_network("192.0.0.171/32"),   # NAT64/DNS64 Discovery (RFC 7050 / RFC 8880)
        ipaddress.ip_network("192.52.193.0/24"),  # Automatic Multicast Tunneling - AMT (RFC 7450)
        ipaddress.ip_network("192.88.99.0/24"),   # Deprecated 6to4 Relay Anycast (RFC 7526)
        ipaddress.ip_network("::ffff:0:0/96"),    # IPv4-mapped IPv6 Address (RFC 4291)
        ipaddress.ip_network("64:ff9b::/96"),     # Well-Known NAT64 Prefix (RFC 6052)
        ipaddress.ip_network("64:ff9b:1::/48"),   # Local-Use IPv4/IPv6 Translation (RFC 8215)
        ipaddress.ip_network("2001::/32"),        # TEREDO (RFC 4380)
        ipaddress.ip_network("2001:3::/32"),      # AMT IPv6 (RFC 7450)
        ipaddress.ip_network("2002::/16"),        # 6to4 (RFC 3056)
    ),

    # IANA Reserved, Benchmarking, Discard, Dummy & Special-Purpose Protocol Blocks
    "reserved": (
        ipaddress.ip_network("192.0.0.8/32"),     # IPv4 Dummy Address (RFC 7600)
        ipaddress.ip_network("198.18.0.0/15"),    # Network Interconnect Benchmarking (RFC 2544)
        ipaddress.ip_network("240.0.0.0/4"),      # Reserved for Future Use / Class E (RFC 1112)
        ipaddress.ip_network("100::/64"),         # Discard-Only Address Block (RFC 6666)
        ipaddress.ip_network("100:0:0:1::/64"),   # Dummy IPv6 Prefix (RFC 9780)
        ipaddress.ip_network("2001:2::/48"),      # IPv6 Benchmarking (RFC 5180)
        ipaddress.ip_network("2001:10::/28"),     # Deprecated ORCHID (RFC 4843)
        ipaddress.ip_network("2001:20::/28"),     # ORCHIDv2 (RFC 7343)
        ipaddress.ip_network("2001:30::/28"),     # Drone Remote ID Protocol DETs (RFC 9374)
        ipaddress.ip_network("5f00::/16"),        # Segment Routing SRv6 SIDs (RFC 9602)
    ),

    # IANA Protocol Assignment Superblocks (contains routable sub-allocations)
    "ietf_protocol": (
        ipaddress.ip_network("192.0.0.0/24"),     # IANA IPv4 Special Purpose Pool (RFC 6890)
        ipaddress.ip_network("2001::/23"),        # IANA IPv6 Special Purpose Pool (RFC 2928)
    ),

    # IANA Protocol Anycast & Major Public DNS Anycast Ranges
    "anycast": (
        ipaddress.ip_network("192.0.0.9/32"),     # Port Control Protocol Anycast (RFC 7723)
        ipaddress.ip_network("192.0.0.10/32"),    # TURN Anycast (RFC 8155)
        ipaddress.ip_network("192.31.196.0/24"),  # AS112-v4 Anycast (RFC 7535)
        ipaddress.ip_network("192.88.99.2/32"),   # 6a44-relay Anycast (RFC 6751)
        ipaddress.ip_network("192.175.48.0/24"),  # Direct Delegation AS112 Anycast (RFC 7534)
        ipaddress.ip_network("2001:1::1/128"),    # Port Control Protocol Anycast (RFC 7723)
        ipaddress.ip_network("2001:1::2/128"),    # TURN Anycast (RFC 8155)
        ipaddress.ip_network("2001:1::3/128"),    # DNS-SD SRP Anycast (RFC 9665)
        ipaddress.ip_network("2001:4:112::/48"),  # AS112-v6 Anycast (RFC 7535)
        ipaddress.ip_network("2620:4f:8000::/48"),# Direct Delegation AS112 IPv6 (RFC 7534)
        # Common Public DNS Anycast (avoid SSH probing)
        ipaddress.ip_network("1.1.1.0/24"),       # Cloudflare DNS
        ipaddress.ip_network("1.0.0.0/24"),       # Cloudflare DNS
        ipaddress.ip_network("8.8.8.0/24"),       # Google Public DNS
        ipaddress.ip_network("8.8.4.0/24"),       # Google Public DNS
        ipaddress.ip_network("9.9.9.0/24"),       # Quad9 DNS
        ipaddress.ip_network("2606:4700:4700::/48"), # Cloudflare DNS IPv6
        ipaddress.ip_network("2001:4860:4860::/48"), # Google Public DNS IPv6
        ipaddress.ip_network("2620:fe::/48"),     # Quad9 DNS IPv6
    ),
}

# Aggregate of all non-globally-routable / special-purpose tokens
SPECIAL_TOKENS = (
    "rfc4193",
    "rfc1918",
    "rfc6598",
    "loopback",
    "link_local",
    "multicast",
    "documentation",
    "transition",
    "reserved",
)

# Tokens that are unconditionally blocked during address resolution
ALWAYS_BLOCKED_TOKENS = (
    "multicast",
    "link_local",
    "documentation",
    "reserved",
    "anycast",
)

class NetworkMatcher:
    def __init__(self, custom_lists=None):
        self.custom_lists = {}
        for name, cidrs in (custom_lists or {}).items():
            if not isinstance(name, str) or not isinstance(cidrs, list):
                continue
            parsed = []
            for net_str in cidrs:
                try:
                    parsed.append(ipaddress.ip_network(str(net_str).strip(), strict=False))
                except ValueError:
                    continue
            self.custom_lists[name.lower().strip()] = tuple(parsed)

    def matches_token(self, ip_obj, token):
        if not isinstance(token, str):
            return False
        token = token.lower().strip()

        if token == "ipv6":
            return ip_obj.version == 6
        if token == "ipv4":
            return ip_obj.version == 4
        if token == "special":
            return any(self.matches_token(ip_obj, t) for t in SPECIAL_TOKENS)

        if token in self.custom_lists:
            return any(ip_obj in net for net in self.custom_lists[token])

        if token in BUILTIN_NETWORKS:
            return any(ip_obj in net for net in BUILTIN_NETWORKS[token])

        try:
            return ip_obj in ipaddress.ip_network(token, strict=False)
        except ValueError:
            return False

    def matches_any(self, ip_obj, tokens):
        return any(self.matches_token(ip_obj, t) for t in (tokens or []))
