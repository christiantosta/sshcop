##
# @file sshcop/resolvers/interface.py
# @brief Zero-subprocess Linux interface resolver using /proc and UDP getsockname().
#
# SPDX-FileCopyrightText: 2026 Christian Tosta
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import ipaddress
import os
import socket
import struct

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
RouteEntry = tuple[int, int, IPNetwork, str, IPAddress]


class InterfaceResolver:
    """Lazy, zero-subprocess Linux interface resolver using /proc and UDP getsockname()."""

    def __init__(self) -> None:
        self._local_ip_to_iface: dict[str, str] | None = None
        self._route_cache: dict[str, str | None] = {}
        self._ipv4_routes: list[RouteEntry] | None = None

    @staticmethod
    def _parse_hex_ipv4(hex_str: str) -> ipaddress.IPv4Address:
        val = int(hex_str, 16)
        return ipaddress.IPv4Address(struct.pack("<I", val))

    def _load_ipv4_routes(self) -> list[RouteEntry]:
        if self._ipv4_routes is not None:
            return self._ipv4_routes

        routes: list[RouteEntry] = []
        try:
            with open("/proc/net/route", "r", encoding="utf-8") as f:
                next(f, None)
                for line in f:
                    parts = line.strip().split("\t")
                    if len(parts) < 8:
                        continue
                    (
                        iface,
                        dst_hex,
                        gw_hex,
                        flags_hex,
                        _ref,
                        _use,
                        metric_str,
                        mask_hex,
                    ) = parts[:8]
                    if not iface or iface == "Local":
                        continue
                    flags = int(flags_hex, 16)
                    if not (flags & 0x1):
                        continue
                    dst_ip = self._parse_hex_ipv4(dst_hex)
                    mask_ip = self._parse_hex_ipv4(mask_hex)
                    gw_ip = self._parse_hex_ipv4(gw_hex)
                    prefix_len = bin(int(mask_ip)).count("1")
                    network = ipaddress.ip_network(
                        f"{dst_ip}/{prefix_len}", strict=False
                    )
                    metric = int(metric_str) if metric_str.isdigit() else 0
                    routes.append((prefix_len, -metric, network, iface, gw_ip))
        except OSError:
            pass

        routes.sort(key=lambda item: (item[0], item[1]), reverse=True)
        self._ipv4_routes = routes
        return routes

    def _route_iface_ipv4(self, ip_obj: IPAddress) -> str | None:
        if ip_obj.version != 4:
            return None
        for _prefix_len, _neg_metric, network, iface, _gw in self._load_ipv4_routes():
            if ip_obj in network:
                return iface
        return None

    def _load_ipv6_local_map(self) -> dict[str, str]:
        mapping: dict[str, str] = {}
        try:
            with open("/proc/net/if_inet6", "r", encoding="utf-8") as f:
                for line in f:
                    parts = line.split()
                    if len(parts) < 6:
                        continue
                    hex_ip, iface = parts[0], parts[5]
                    if len(hex_ip) == 32 and iface and iface != "Local":
                        groups = [hex_ip[i : i + 4] for i in range(0, 32, 4)]
                        try:
                            mapping[str(ipaddress.ip_address(":".join(groups)))] = iface
                        except ValueError:
                            continue
        except OSError:
            pass
        return mapping

    def _load_ipv4_local_map(self) -> dict[str, str]:
        mapping: dict[str, str] = {}
        try:
            with open("/proc/net/fib_trie", "r", encoding="utf-8") as f:
                last_ip: str | None = None
                for raw in f:
                    line = raw.strip()
                    if line.startswith(("|-- ", "+-- ")):
                        token = line[4:].split()[0]
                        if "/" not in token:
                            last_ip = token
                    elif "/32 host LOCAL" in line and last_ip:
                        try:
                            ip_obj = ipaddress.ip_address(last_ip)
                        except ValueError:
                            continue
                        if ip_obj.version == 4:
                            iface = self._route_iface_ipv4(ip_obj)
                            if iface:
                                mapping[str(ip_obj)] = iface
        except OSError:
            pass
        return mapping

    def _load_local_interfaces(self) -> dict[str, str]:
        if self._local_ip_to_iface is not None:
            return self._local_ip_to_iface

        mapping: dict[str, str] = {}
        mapping.update(self._load_ipv6_local_map())
        mapping.update(self._load_ipv4_local_map())
        self._local_ip_to_iface = mapping
        return mapping

    def get_egress_interface(self, ip_obj: IPAddress) -> str | None:
        ip_str = str(ip_obj)
        if ip_str in self._route_cache:
            return self._route_cache[ip_str]

        local_map = self._load_local_interfaces()
        if ip_str in local_map:
            iface: str | None = local_map[ip_str]
            self._route_cache[ip_str] = iface
            return iface

        family = socket.AF_INET6 if ip_obj.version == 6 else socket.AF_INET
        iface = None
        sock: socket.socket | None = None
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

        if not iface and ip_obj.version == 4:
            iface = self._route_iface_ipv4(ip_obj)

        self._route_cache[ip_str] = iface
        return iface

    def get_ingress_interface(self, client_ip_obj: IPAddress) -> str | None:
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

    def list_interfaces(self) -> list[str]:
        """Return sorted list of interface names known from /proc."""
        ifaces: set[str] = set()
        for _prefix_len, _neg_metric, _net, iface, _gw in self._load_ipv4_routes():
            if iface:
                ifaces.add(iface)
        for iface in self._load_local_interfaces().values():
            if iface:
                ifaces.add(iface)
        return sorted(ifaces)
