# -*- coding: utf-8 -*-
## @file tests/test_policy_outbound.py
#  @brief Unit tests for outbound policy keywords (interfaces, hosts, networks, ranges, geoip, fingerprints).
#
#  SPDX-FileCopyrightText: 2026 Christian Tosta
#  SPDX-License-Identifier: GPL-3.0-only

import ipaddress
from unittest.mock import patch
import pytest


@pytest.mark.offline
@pytest.mark.fast
def test_keyword_outbound_interfaces_networks_ranges_hosts(write_yaml, build_stack) -> None:
    cfg_file = write_yaml(
        "outbound_net.yaml",
        """
version: 2
sshd:
  networks:
    corp-vpn:
      - 10.10.0.0/23
  outbound:
    deny:
      interfaces: [eth1]
      hosts:
        - "*.untrusted.example"
      ranges:
        - 93.184.216.50/32
    allow:
      interfaces: [wg0]
      networks: [corp-vpn]
      hosts:
        - allowed.example.org
      ranges:
        - 93.184.216.0/24
""",
    )
    _cfg, matcher, _res, _in, outbound = build_stack(cfg_file)

    with patch.object(matcher.iface_resolver, "get_egress_interface", return_value="eth0"):
        assert outbound.is_ip_authorized("good.example.org", ipaddress.ip_address("93.184.216.34")) is True
        assert outbound.is_ip_authorized("evil.untrusted.example", ipaddress.ip_address("93.184.216.34")) is False
        assert outbound.is_ip_authorized("good.example.org", ipaddress.ip_address("93.184.216.50")) is False
        assert outbound.is_ip_authorized("vpn-node", ipaddress.ip_address("10.10.0.15")) is True
        assert outbound.is_ip_authorized("allowed.example.org", ipaddress.ip_address("1.1.1.1")) is True
        assert outbound.is_ip_authorized("unlisted.example.org", ipaddress.ip_address("1.1.1.1")) is False

    with patch.object(matcher.iface_resolver, "get_egress_interface", return_value="eth1"):
        assert outbound.is_ip_authorized("vpn-node", ipaddress.ip_address("10.10.0.15")) is False

    with patch.object(matcher.iface_resolver, "get_egress_interface", return_value="wg0"):
        assert outbound.is_ip_authorized("unlisted.example.org", ipaddress.ip_address("1.1.1.1")) is True


@pytest.mark.offline
@pytest.mark.fast
def test_keyword_outbound_geoip_and_fingerprints(write_yaml, build_stack) -> None:
    good_fp = "ed25519:SHA256:izMW824XxGiYTN6kG5PZvHKgGw6GfpFz4V9+yxygVtg"
    bad_fp = "ssh-rsa:SHA256:0000000000000000000000000000000000000000000"
    cfg_file = write_yaml(
        "outbound_geo_fp.yaml",
        f"""
version: 2
sshd:
  outbound:
    deny:
      geoip: [CN]
      fingerprints:
        - {bad_fp}
    allow:
      geoip: [BR]
      fingerprints:
        - {good_fp}
""",
    )
    _cfg, _matcher, resolver, _in, outbound = build_stack(cfg_file)

    geo_map = {"200.150.10.1": "BR", "223.5.5.5": "CN"}
    with patch.object(
        resolver,
        "matches_geoip_any",
        side_effect=lambda ip, codes: geo_map.get(str(ip)) in [c.upper() for c in codes],
    ):
        assert outbound.is_ip_authorized("br-host", ipaddress.ip_address("200.150.10.1")) is True
        assert outbound.is_ip_authorized("cn-host", ipaddress.ip_address("223.5.5.5")) is False

    assert bad_fp in outbound.deny_rules["fingerprints"]
    assert good_fp in outbound.allow_rules["fingerprints"]
