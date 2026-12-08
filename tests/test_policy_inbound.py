##
# @file tests/test_policy_inbound.py
# @brief Unit tests for inbound policy keywords (interfaces, networks, ranges, hosts, geoip, users).
#
# SPDX-FileCopyrightText: 2026 Christian Tosta
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import grp
import ipaddress
import pwd
from collections.abc import Callable
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
StackTuple = tuple[Any, Any, Any, Any, Any]


@pytest.mark.offline
@pytest.mark.fast
def test_keyword_inbound_interfaces_networks_ranges(
    write_yaml: Callable[[str, str], Path],
    build_stack: Callable[[Path], StackTuple],
) -> None:
    cfg_iface = write_yaml(
        "inbound_iface.yaml",
        """
version: 2
sshd:
  inbound:
    deny:
      interfaces: [eth1]
    allow:
      interfaces: [wg0]
      ranges:
        - 0.0.0.0/0
""",
    )
    _c1, _m1, _r1, in_iface, _o1 = build_stack(cfg_iface)
    with patch.object(
        in_iface.interface_resolver, "get_ingress_interface", return_value="wg0"
    ):
        assert in_iface.is_network_allowed(ipaddress.ip_address("203.0.113.20")) is True
    with patch.object(
        in_iface.interface_resolver, "get_ingress_interface", return_value="eth1"
    ):
        assert (
            in_iface.is_network_allowed(ipaddress.ip_address("203.0.113.20")) is False
        )
    with patch.object(
        in_iface.interface_resolver, "get_ingress_interface", return_value="eth0"
    ):
        assert (
            in_iface.is_network_allowed(ipaddress.ip_address("203.0.113.20")) is False
        )

    cfg_net = write_yaml(
        "inbound_net.yaml",
        """
version: 2
sshd:
  networks:
    office-lan:
      - 192.168.7.0/24
  inbound:
    deny:
      ranges:
        - 192.168.7.99/32
    allow:
      networks: [office-lan]
      ranges:
        - 198.51.100.0/24
""",
    )
    _c2, _m2, _r2, in_net, _o2 = build_stack(cfg_net)
    assert in_net.is_network_allowed(ipaddress.ip_address("192.168.7.10")) is True
    assert in_net.is_network_allowed(ipaddress.ip_address("192.168.7.99")) is False
    assert in_net.is_network_allowed(ipaddress.ip_address("198.51.100.20")) is True
    assert in_net.is_network_allowed(ipaddress.ip_address("203.0.113.20")) is False


@pytest.mark.offline
@pytest.mark.fast
def test_keyword_inbound_hosts(
    write_yaml: Callable[[str, str], Path],
    build_stack: Callable[[Path], StackTuple],
) -> None:
    cfg_file = write_yaml(
        "inbound_hosts.yaml",
        """
version: 2
sshd:
  inbound:
    deny:
      hosts:
        - blocked.trusted.example.org
    allow:
      hosts:
        - "*.trusted.example.org"
""",
    )
    _cfg, _matcher, _resolver, inbound, _out = build_stack(cfg_file)

    host_by_ip = {
        "198.51.100.10": "host1.trusted.example.org",
        "198.51.100.11": "blocked.trusted.example.org",
        "198.51.100.99": "untrusted.example.net",
    }

    def _fake_matches_host(ip_obj: IPAddress, pats: list[str] | None) -> bool:
        hostname = host_by_ip.get(str(ip_obj))
        if not hostname or not pats:
            return False
        for pat in pats:
            if pat == hostname:
                return True
            if pat.startswith("*.") and hostname.endswith(pat[1:]):
                return True
        return False

    with patch.object(inbound, "matches_host", side_effect=_fake_matches_host):
        assert inbound.is_network_allowed(ipaddress.ip_address("198.51.100.10")) is True
        assert (
            inbound.is_network_allowed(ipaddress.ip_address("198.51.100.11")) is False
        )
        assert (
            inbound.is_network_allowed(ipaddress.ip_address("198.51.100.99")) is False
        )


@pytest.mark.offline
@pytest.mark.fast
def test_keyword_inbound_geoip(
    write_yaml: Callable[[str, str], Path],
    build_stack: Callable[[Path], StackTuple],
) -> None:
    cfg_file = write_yaml(
        "inbound_geoip.yaml",
        """
version: 2
sshd:
  inbound:
    deny:
      geoip: [CN, RU]
    allow:
      geoip: [BR, PT]
      ranges:
        - 0.0.0.0/0
""",
    )
    _cfg, _matcher, _resolver, inbound, _out = build_stack(cfg_file)

    geo_map = {
        "200.150.10.1": "BR",
        "193.136.10.1": "PT",
        "223.5.5.5": "CN",
        "8.8.8.8": "US",
    }

    def _fake_geo(ip_obj: IPAddress, codes: list[str] | None) -> bool:
        country = geo_map.get(str(ip_obj))
        return bool(country and country in [c.upper() for c in (codes or [])])

    with (
        patch.object(inbound, "matches_geoip_any", side_effect=_fake_geo),
        patch.object(inbound, "allows_geoip", side_effect=_fake_geo),
    ):
        assert inbound.is_network_allowed(ipaddress.ip_address("200.150.10.1")) is True
        assert inbound.is_network_allowed(ipaddress.ip_address("193.136.10.1")) is True
        assert inbound.is_network_allowed(ipaddress.ip_address("223.5.5.5")) is False
        assert inbound.is_network_allowed(ipaddress.ip_address("8.8.8.8")) is False


@pytest.mark.offline
@pytest.mark.fast
def test_keyword_inbound_users(
    write_yaml: Callable[[str, str], Path],
    build_stack: Callable[[Path], StackTuple],
) -> None:
    cfg_file = write_yaml(
        "inbound_users.yaml",
        """
version: 2
sshd:
  inbound:
    deny:
      users:
        - root
        - "@blockedgrp"
    allow:
      ranges:
        - 198.51.100.0/24
      users:
        - "@developers"
        - deploy
""",
    )
    _cfg, _matcher, _res, inbound, _out = build_stack(cfg_file)

    fake_users = {
        "root": pwd.struct_passwd(("root", "x", 0, 0, "root", "/root", "/bin/bash")),
        "deploy": pwd.struct_passwd(
            ("deploy", "x", 1001, 1001, "deploy", "/home/deploy", "/bin/bash")
        ),
        "alice": pwd.struct_passwd(
            ("alice", "x", 1002, 1002, "alice", "/home/alice", "/bin/bash")
        ),
        "mallory": pwd.struct_passwd(
            ("mallory", "x", 1004, 1004, "mallory", "/home/mallory", "/bin/bash")
        ),
    }
    fake_groups = {
        "wheel": grp.struct_group(("wheel", "x", 10, ["admin"])),
        "adm": grp.struct_group(("adm", "x", 4, [])),
        "developers": grp.struct_group(("developers", "x", 2001, ["alice"])),
        "blockedgrp": grp.struct_group(("blockedgrp", "x", 2002, ["mallory"])),
    }

    with (
        patch("pwd.getpwnam", side_effect=lambda u: fake_users[u]),
        patch("grp.getgrnam", side_effect=lambda g: fake_groups[g]),
        patch("grp.getgrall", return_value=list(fake_groups.values())),
    ):
        assert inbound.is_user_allowed("deploy") is True
        assert inbound.is_user_allowed("alice") is True
        assert inbound.is_user_allowed("mallory") is False
        assert inbound.is_user_allowed("root") is False
