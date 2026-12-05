# -*- coding: utf-8 -*-
## @file networks.py
#  @brief Built-in IANA RFC special-purpose network definitions, wildcard host matcher, and lazy interface resolver.
#
#  SPDX-FileCopyrightText: 2026 Christian Tosta
#  SPDX-License-Identifier: GPL-3.0-only

import os
import re
import socket
import fnmatch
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

# Broad RFC/special tokens forbidden inside 'allow' rules (Issue #3 / #6)
DISALLOWED_ALLOW_TOKENS = frozenset(SPECIAL_TOKENS) | frozenset({"special", "ietf_protocol", "anycast"})

# OpenSSH-style wildcard hostname pattern: exact hostname or '*.domain.tld'
HOSTNAME_GLOB_RE = re.compile(
    r"^(\*\.)?[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)


def is_valid_hostname_pattern(pattern):
    if not isinstance(pattern, str):
        return False
    p = pattern.strip().rstrip(".")
    if not p or len(p) > 253 or p.startswith("."):
        return False
    return bool(HOSTNAME_GLOB_RE.match(p))


def match_hostname(hostname, patterns):
    if not hostname or not patterns:
        return False
    host = hostname.strip().rstrip(".").lower()
    for pat in patterns:
        if not isinstance(pat, str):
            continue
        p = pat.strip().rstrip(".").lower()
        if not p:
            continue
        if p.startswith("*."):
            suffix = p[2:]
            if host == suffix or host.endswith("." + suffix):
                return True
        elif "*" in p:
            if fnmatch.fnmatchcase(host, p):
                return True
        else:
            if host == p:
                return True
    return False

class InterfaceResolver:
    """Lazy, zero-subprocess Linux interface resolver using kernel fib_trie/if_inet6 + UDP getsockname()."""

    def __init__(self):
        self._local_ip_to_iface = None
        self._route_cache = {}

    def _load_local_interfaces(self):
        if self._local_ip_to_iface is not None:
            return self._local_ip_to_iface

        mapping = {}

        try:
            with open("/proc/net/fib_trie", "r", encoding="utf-8") as f:
                current_iface = None
                last_ip = None
                for raw in f:
                    line = raw.rstrip("\n")
                    if line and not line.startswith(" "):
                        current_iface = line.rstrip(":")
                        last_ip = None
                        continue
                    stripped = line.strip()
                    if stripped.startswith("|-- ") or stripped.startswith("+-- "):
                        token = stripped[4:].split()[0]
                        if "/" not in token:
                            last_ip = token
                    elif "/32 host LOCAL" in stripped and last_ip and current_iface:
                        try:
                            mapping[str(ipaddress.ip_address(last_ip))] = current_iface
                        except ValueError:
                            pass
        except OSError:
            pass

        try:
            with open("/proc/net/if_inet6", "r", encoding="utf-8") as f:
                for line in f:
                    parts = line.split()
                    if len(parts) >= 6:
                        hex_ip, iface = parts[0], parts[5]
                        if len(hex_ip) == 32:
                            groups = [hex_ip[i : i + 4] for i in range(0, 32, 4)]
                            try:
                                ip_str = str(ipaddress.ip_address(":".join(groups)))
                                mapping[ip_str] = iface
                            except ValueError:
                                pass
        except OSError:
            pass

        self._local_ip_to_iface = mapping
        return mapping

    def get_egress_interface(self, ip_obj):
        ip_str = str(ip_obj)
        if ip_str in self._route_cache:
            return self._route_cache[ip_str]

        local_map = self._load_local_interfaces()
        if ip_str in local_map:
            iface = local_map[ip_str]
            self._route_cache[ip_str] = iface
            return iface

        family = socket.AF_INET6 if ip_obj.version == 6 else socket.AF_INET
        iface = None
        sock = None
        try:
            sock = socket.socket(family, socket.SOCK_DGRAM)
            sock.connect((ip_str, 9))
            src_ip = str(ipaddress.ip_address(sock.getsockname()[0]))
            iface = local_map.get(src_ip)
        except OSError:
            iface = None
        finally:
            if sock is not None:
                sock.close()

        self._route_cache[ip_str] = iface
        return iface

    def get_ingress_interface(self, client_ip_obj):
        ssh_conn = os.environ.get("SSH_CONNECTION", "").split()
        if len(ssh_conn) >= 3:
            try:
                local_dst = str(ipaddress.ip_address(ssh_conn[2]))
                local_map = self._load_local_interfaces()
                if local_dst in local_map:
                    return local_map[local_dst]
            except ValueError:
                pass
        return self.get_egress_interface(client_ip_obj)


class NetworkMatcher:
    def __init__(self, custom_networks=None):
        self.custom_networks = {}
        self.iface_resolver = InterfaceResolver()

        for name, cidrs in (custom_networks or {}).items():
            if not isinstance(name, str) or not isinstance(cidrs, list):
                continue
            parsed = []
            for net_str in cidrs:
                try:
                    parsed.append(ipaddress.ip_network(str(net_str).strip(), strict=False))
                except ValueError:
                    continue
            self.custom_networks[name.lower().strip()] = tuple(parsed)

    def is_disallowed_allow_token(self, token):
        if not isinstance(token, str):
            return False
        clean = token.strip().lstrip("!").lower()
        return clean in DISALLOWED_ALLOW_TOKENS

    def matches_token(self, ip_obj, token, allow_rfc_tokens=True):
        if not isinstance(token, str):
            return False
        raw = token.lower().strip()
        negated = raw.startswith("!")
        clean = raw[1:] if negated else raw

        if not allow_rfc_tokens and clean in DISALLOWED_ALLOW_TOKENS:
            return False

        if clean == "ipv6":
            matched = ip_obj.version == 6
        elif clean == "ipv4":
            matched = ip_obj.version == 4
        elif clean == "special":
            matched = any(self.matches_token(ip_obj, t, allow_rfc_tokens=True) for t in SPECIAL_TOKENS)
        elif clean in self.custom_networks:
            matched = any(ip_obj in net for net in self.custom_networks[clean])
        elif clean in BUILTIN_NETWORKS:
            matched = any(ip_obj in net for net in BUILTIN_NETWORKS[clean])
        else:
            try:
                matched = ip_obj in ipaddress.ip_network(clean, strict=False)
            except ValueError:
                return False

        return (not matched) if negated else matched

    def matches_any(self, ip_obj, tokens, allow_rfc_tokens=True):
        return any(self.matches_token(ip_obj, t, allow_rfc_tokens=allow_rfc_tokens) for t in (tokens or []))

    def matches_network_names(self, ip_obj, network_names):
        if not network_names:
            return False
        for name in network_names:
            nets = self.custom_networks.get(str(name).lower().strip())
            if nets and any(ip_obj in net for net in nets):
                return True
        return False
