##
# @file tests/test_policy_outbound.py
# @brief Unit tests for outbound policy evaluation (interfaces, networks, ranges, hosts, geoip).
#
# SPDX-FileCopyrightText: 2026 Christian Tosta
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import ipaddress
from collections.abc import Callable
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
StackTuple = tuple[Any, Any, Any, Any, Any]


@pytest.mark.offline
@pytest.mark.fast
def test_keyword_outbound_interfaces_networks_ranges(
    write_yaml: Callable[[str, str], Path],
    build_stack: Callable[[Path], StackTuple],
) -> None:
    cfg_iface = write_yaml(
        "outbound_iface.yaml",
        """
version: 2
sshd:
  outbound:
    deny:
      interfaces: [eth1]
    allow:
      interfaces: [wg0]
      ranges:
        - 0.0.0.0/0
""",
    )
    _c1, _m1, _r1, _in1, out_iface = build_stack(cfg_iface)
    with patch.object(
        out_iface.interface_resolver, "get_egress_interface", return_value="wg0"
    ):
        assert (
            out_iface.is_ip_authorized(
                "target.example.org", ipaddress.ip_address("203.0.113.20")
            )
            is True
        )
    with patch.object(
        out_iface.interface_resolver, "get_egress_interface", return_value="eth1"
    ):
        assert (
            out_iface.is_ip_authorized(
                "target.example.org", ipaddress.ip_address("203.0.113.20")
            )
            is False
        )
    with patch.object(
        out_iface.interface_resolver, "get_egress_interface", return_value="eth0"
    ):
        assert (
            out_iface.is_ip_authorized(
                "target.example.org", ipaddress.ip_address("203.0.113.20")
            )
            is False
        )

    cfg_net = write_yaml(
        "outbound_net.yaml",
        """
version: 2
sshd:
  networks:
    corp-lan:
      - 192.168.7.0/24
  outbound:
    deny:
      ranges:
        - 192.168.7.99/32
    allow:
      networks: [corp-lan]
      ranges:
        - 198.51.100.0/24
""",
    )
    _c2, _m2, _r2, _in2, out_net = build_stack(cfg_net)
    assert (
        out_net.is_ip_authorized(
            "app.example.org", ipaddress.ip_address("192.168.7.10")
        )
        is True
    )
    assert (
        out_net.is_ip_authorized(
            "app.example.org", ipaddress.ip_address("192.168.7.99")
        )
        is False
    )
    assert (
        out_net.is_ip_authorized(
            "app.example.org", ipaddress.ip_address("198.51.100.20")
        )
        is True
    )
    assert (
        out_net.is_ip_authorized(
            "app.example.org", ipaddress.ip_address("203.0.113.20")
        )
        is False
    )


@pytest.mark.offline
@pytest.mark.fast
def test_keyword_outbound_hosts(
    write_yaml: Callable[[str, str], Path],
    build_stack: Callable[[Path], StackTuple],
) -> None:
    cfg_file = write_yaml(
        "outbound_hosts.yaml",
        """
version: 2
sshd:
  outbound:
    deny:
      hosts:
        - blocked.example.org
    allow:
      hosts:
        - "*.example.org"
      ranges:
        - 198.51.100.0/24
""",
    )
    _cfg, _matcher, _resolver, _inbound, outbound = build_stack(cfg_file)
    assert (
        outbound.is_ip_authorized(
            "blocked.example.org", ipaddress.ip_address("198.51.100.10")
        )
        is False
    )
    assert (
        outbound.is_ip_authorized(
            "service.example.org", ipaddress.ip_address("198.51.100.10")
        )
        is True
    )
    assert (
        outbound.is_ip_authorized(
            "outside.other.org", ipaddress.ip_address("203.0.113.50")
        )
        is False
    )


@pytest.mark.offline
@pytest.mark.fast
def test_keyword_outbound_geoip(
    write_yaml: Callable[[str, str], Path],
    build_stack: Callable[[Path], StackTuple],
) -> None:
    cfg_file = write_yaml(
        "outbound_geoip.yaml",
        """
version: 2
sshd:
  outbound:
    deny:
      geoip: [CN, RU]
    allow:
      geoip: [BR, PT]
      ranges:
        - 0.0.0.0/0
""",
    )
    _cfg, _matcher, _resolver, _inbound, outbound = build_stack(cfg_file)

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
        patch.object(outbound, "matches_geoip_any", side_effect=_fake_geo),
        patch.object(outbound, "allows_geoip", side_effect=_fake_geo),
    ):
        assert (
            outbound.is_ip_authorized(
                "host.example.org", ipaddress.ip_address("200.150.10.1")
            )
            is True
        )
        assert (
            outbound.is_ip_authorized(
                "host.example.org", ipaddress.ip_address("193.136.10.1")
            )
            is True
        )
        assert (
            outbound.is_ip_authorized(
                "host.example.org", ipaddress.ip_address("223.5.5.5")
            )
            is False
        )
        assert (
            outbound.is_ip_authorized(
                "host.example.org", ipaddress.ip_address("8.8.8.8")
            )
            is False
        )
