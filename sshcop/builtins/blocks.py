##
# @file sshcop/builtins/blocks.py
# @brief Built-in IANA RFC special-purpose network definitions and token sets.
#
# SPDX-FileCopyrightText: 2026 Christian Tosta
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import ipaddress

IpNet = ipaddress.IPv4Network | ipaddress.IPv6Network

BUILTIN_NETWORKS: dict[str, tuple[IpNet, ...]] = {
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
        ipaddress.ip_network("0.0.0.0/8"),
        ipaddress.ip_network("127.0.0.0/8"),
        ipaddress.ip_network("::/128"),
        ipaddress.ip_network("::1/128"),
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
        ipaddress.ip_network("192.0.2.0/24"),
        ipaddress.ip_network("198.51.100.0/24"),
        ipaddress.ip_network("203.0.113.0/24"),
        ipaddress.ip_network("2001:db8::/32"),
        ipaddress.ip_network("3fff::/20"),
    ),
    # IPv4/IPv6 Transition, Translation & Tunneling Mechanisms
    "transition": (
        ipaddress.ip_network("192.0.0.0/29"),
        ipaddress.ip_network("192.0.0.170/32"),
        ipaddress.ip_network("192.0.0.171/32"),
        ipaddress.ip_network("192.52.193.0/24"),
        ipaddress.ip_network("192.88.99.0/24"),
        ipaddress.ip_network("::ffff:0:0/96"),
        ipaddress.ip_network("64:ff9b::/96"),
        ipaddress.ip_network("64:ff9b:1::/48"),
        ipaddress.ip_network("2001::/32"),
        ipaddress.ip_network("2001:3::/32"),
        ipaddress.ip_network("2002::/16"),
    ),
    # IANA Reserved, Benchmarking, Discard, Dummy & Special-Purpose Protocol Blocks
    "reserved": (
        ipaddress.ip_network("192.0.0.8/32"),
        ipaddress.ip_network("198.18.0.0/15"),
        ipaddress.ip_network("240.0.0.0/4"),
        ipaddress.ip_network("100::/64"),
        ipaddress.ip_network("100:0:0:1::/64"),
        ipaddress.ip_network("2001:2::/48"),
        ipaddress.ip_network("2001:10::/28"),
        ipaddress.ip_network("2001:20::/28"),
        ipaddress.ip_network("2001:30::/28"),
        ipaddress.ip_network("5f00::/16"),
    ),
    # IANA Protocol Assignment Superblocks
    "ietf_protocol": (
        ipaddress.ip_network("192.0.0.0/24"),
        ipaddress.ip_network("2001::/23"),
    ),
    # IANA Protocol Anycast & Major Public DNS Anycast Ranges
    "anycast": (
        ipaddress.ip_network("192.0.0.9/32"),
        ipaddress.ip_network("192.0.0.10/32"),
        ipaddress.ip_network("192.31.196.0/24"),
        ipaddress.ip_network("192.88.99.2/32"),
        ipaddress.ip_network("192.175.48.0/24"),
        ipaddress.ip_network("2001:1::1/128"),
        ipaddress.ip_network("2001:1::2/128"),
        ipaddress.ip_network("2001:1::3/128"),
        ipaddress.ip_network("2001:4:112::/48"),
        ipaddress.ip_network("2620:4f:8000::/48"),
        ipaddress.ip_network("1.1.1.0/24"),
        ipaddress.ip_network("1.0.0.0/24"),
        ipaddress.ip_network("8.8.8.0/24"),
        ipaddress.ip_network("8.8.4.0/24"),
        ipaddress.ip_network("9.9.9.0/24"),
        ipaddress.ip_network("2606:4700:4700::/48"),
        ipaddress.ip_network("2001:4860:4860::/48"),
        ipaddress.ip_network("2620:fe::/48"),
    ),
}

SPECIAL_TOKENS: tuple[str, ...] = (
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

ALWAYS_BLOCKED_TOKENS: tuple[str, ...] = (
    "multicast",
    "link_local",
    "documentation",
    "reserved",
    "anycast",
)

DISALLOWED_ALLOW_TOKENS: frozenset[str] = frozenset(SPECIAL_TOKENS) | frozenset(
    {"special", "ietf_protocol", "anycast"}
)
