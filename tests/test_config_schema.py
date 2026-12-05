# -*- coding: utf-8 -*-
## @file tests/test_config_schema.py
#  @brief Unit tests for root schema keywords, networks, endpoints, prefer, geoip_db, and layering.
#
#  SPDX-FileCopyrightText: 2026 Christian Tosta
#  SPDX-License-Identifier: GPL-3.0-only

import ipaddress
from pathlib import Path
from unittest.mock import patch
import pytest

from sshcop.config import Config
from sshcop.networks import NetworkMatcher
from sshcop.resolver import HostResolver
from sshcop.policies.inbound import InboundPolicy
from sshcop.policies.outbound import OutboundProxy, _normalize_bound_fingerprint
from sshcop.commands.check import ConfigChecker
from tests.conftest import ROOT_DIR


@pytest.mark.offline
@pytest.mark.fast
def test_schema_root_and_default_config() -> None:
    cfg_path = ROOT_DIR / "config" / "config.yaml"
    cfg = Config(str(cfg_path), load_user_config=False)
    matcher = NetworkMatcher(cfg.networks)
    checker = ConfigChecker(cfg, matcher)
    assert checker.validate(), f"Default config/config.yaml failed validation: {checker.errors}"


@pytest.mark.offline
@pytest.mark.fast
def test_legacy_sshd_deny_rejected(write_yaml) -> None:
    bad_cfg = write_yaml(
        "legacy.yaml",
        """
version: 2
sshd:
  deny: ALL
""",
    )
    with pytest.raises(ValueError, match="Legacy 'sshd.deny'"):
        Config(str(bad_cfg), load_user_config=False)


@pytest.mark.offline
@pytest.mark.fast
def test_keyword_networks(write_yaml, build_stack) -> None:
    cfg_file = write_yaml(
        "networks.yaml",
        """
version: 2
sshd:
  networks:
    corp-lan:
      - 2001:db8:10::/48
      - 198.51.100.0/24
    builtin-priv:
      - 10.0.0.0/8
""",
    )
    cfg, matcher, _res, _in, _out = build_stack(cfg_file)
    assert matcher.matches_network_names(ipaddress.ip_address("2001:db8:10::5"), ["corp-lan"]) is True
    assert matcher.matches_network_names(ipaddress.ip_address("198.51.100.42"), ["corp-lan"]) is True
    assert matcher.matches_network_names(ipaddress.ip_address("10.0.0.1"), ["builtin-priv"]) is True
    assert matcher.matches_network_names(ipaddress.ip_address("93.184.216.34"), ["corp-lan"]) is False
    assert ConfigChecker(cfg, matcher).validate() is True


@pytest.mark.offline
@pytest.mark.fast
def test_keyword_endpoints(write_yaml, build_stack) -> None:
    fp_val = "ed25519:SHA256:izMW824XxGiYTN6kG5PZvHKgGw6GfpFz4V9+yxygVtg"
    cfg_file = write_yaml(
        "endpoints.yaml",
        f"""
version: 2
sshd:
  endpoints:
    gate.example.org:
      addresses:
        - 2001:db8:10::1
        - 203.0.113.10
      fingerprints:
        - {fp_val}
    db.internal.example.org:
      addresses:
        - 172.16.1.143
      jump_host: gate.example.org
      fingerprints:
        - {fp_val}
""",
    )
    cfg, matcher, resolver, _in, _out = build_stack(cfg_file)
    checker = ConfigChecker(cfg, matcher)
    assert checker.validate() is True, f"Endpoint validation failed: {checker.errors}"

    gate_cfg = resolver.get_endpoint_config("gate.example.org")
    assert gate_cfg["fingerprints"] == [fp_val]

    db_cfg = resolver.get_endpoint_config("db.internal.example.org")
    assert db_cfg["jump_host"] == "gate.example.org"

    algo, digest = _normalize_bound_fingerprint(fp_val)
    assert algo == "ed25519"
    assert digest == "SHA256:izMW824XxGiYTN6kG5PZvHKgGw6GfpFz4V9+yxygVtg"



@pytest.mark.offline
@pytest.mark.fast
def test_keyword_prefer(write_yaml, build_stack) -> None:
    cfg_file = write_yaml(
        "prefer.yaml",
        """
version: 2
sshd:
  endpoints:
    dual.example.org:
      addresses:
        - 2600:1406:bc00::1
        - 93.184.216.34
        - 10.20.30.40
  prefer:
    default: [rfc4193, rfc1918, ipv6, ipv4, "!rfc6598"]
    eth0: [ipv4, ipv6, "!rfc1918"]
""",
    )
    cfg, matcher, resolver, _in, _out = build_stack(cfg_file)
    assert ConfigChecker(cfg, matcher).validate() is True

    with patch.object(matcher.iface_resolver, "get_egress_interface", return_value="wg0"):
        ips_default = resolver.resolve_and_sort("dual.example.org")
        assert [str(ip) for ip in ips_default] == [
            "10.20.30.40",
            "2600:1406:bc00::1",
            "93.184.216.34",
        ]

    with patch.object(matcher.iface_resolver, "get_egress_interface", return_value="eth0"):
        ips_eth0 = resolver.resolve_and_sort("dual.example.org")
        assert [str(ip) for ip in ips_eth0] == [
            "93.184.216.34",
            "2600:1406:bc00::1",
        ]


@pytest.mark.offline
@pytest.mark.fast
def test_keyword_geoip_db(tmp_path: Path, write_yaml, build_stack) -> None:
    missing_db = tmp_path / "nonexistent-GeoLite2.mmdb"
    cfg_file = write_yaml(
        "geoip_db.yaml",
        f"""
version: 2
sshd:
  geoip_db: {missing_db}
""",
    )
    cfg, matcher, _res, _in, _out = build_stack(cfg_file)
    assert cfg.geoip_db == str(missing_db)
    checker = ConfigChecker(cfg, matcher)
    assert checker.validate() is False
    assert any("geoip_db" in err.lower() or "mmdb" in err.lower() or "geoip" in err.lower() for err in checker.errors)


@pytest.mark.offline
@pytest.mark.fast
def test_multi_user_privilege_isolation(write_yaml) -> None:
    sys_cfg = write_yaml(
        "sys.yaml",
        """
version: 2
sshd:
  inbound:
    allow:
      ranges:
        - 192.168.7.0/24
  outbound:
    deny:
      hosts:
        - forbidden.internal
    allow:
      ranges:
        - 0.0.0.0/0
""",
    )
    usr_cfg = write_yaml(
        "user.yaml",
        """
version: 2
sshd:
  inbound:
    allow:
      ranges:
        - 0.0.0.0/0
  outbound:
    deny:
      hosts:
        - github.com
    allow:
      hosts:
        - forbidden.internal
        - allowed.example.org
      ranges:
        - 198.51.100.0/24
""",
    )
    cfg = Config(str(sys_cfg), load_user_config=False)
    user_sshd = cfg._validate_and_read_yaml(str(usr_cfg), is_system=False)
    cfg._apply_user_layer(user_sshd, str(usr_cfg))

    matcher = NetworkMatcher(cfg.networks)
    resolver = HostResolver(matcher, prefer_rules=cfg.prefer, endpoints=cfg.endpoints)
    inbound = InboundPolicy(cfg, matcher, resolver)
    outbound = OutboundProxy(cfg, matcher, resolver)

    assert inbound.is_network_allowed(ipaddress.ip_address("203.0.113.10")) is False
    assert outbound.is_ip_authorized("forbidden.internal", ipaddress.ip_address("198.51.100.5")) is False
    assert outbound.is_ip_authorized("github.com", ipaddress.ip_address("198.51.100.5")) is False
    assert outbound.is_ip_authorized("other.example.org", ipaddress.ip_address("203.0.113.10")) is False
    assert outbound.is_ip_authorized("allowed.example.org", ipaddress.ip_address("198.51.100.5")) is True


@pytest.mark.offline
@pytest.mark.fast
def test_multi_config_colon_and_dump(write_yaml) -> None:
    base_cfg = write_yaml(
        "base.yaml",
        """
version: 2
sshd:
  networks:
    lan:
      - 198.51.100.0/24
  outbound:
    deny:
      hosts:
        - a.example.org
""",
    )
    over_cfg = write_yaml(
        "override.yaml",
        """
version: 2
sshd:
  outbound:
    deny:
      hosts:
        - b.example.org
""",
    )
    cfg = Config(f"{base_cfg}:{over_cfg}", load_user_config=False)
    assert len(cfg.loaded_files) == 2
    assert cfg.outbound["deny"]["hosts"] == ["a.example.org", "b.example.org"]

    dumped = cfg.dump_yaml()
    assert "lan:" in dumped
    assert "a.example.org" in dumped
    assert "b.example.org" in dumped
