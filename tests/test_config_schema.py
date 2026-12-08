##
# @file tests/test_config_schema.py
# @brief Unit tests for root schema keywords, networks, endpoints, prefer, geoip_db, and layering.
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

from sshcop.commands.check import ConfigChecker
from sshcop.config import ConfigLoader, ConfigParser, ConfigValidationError
from sshcop.resolvers import PreferProfileResolver
from tests.conftest import ROOT_DIR


def _load_parsed(paths: list[str], validate: bool = True) -> dict[str, Any]:
    loader = ConfigLoader(require_jsonschema=validate)
    parser = ConfigParser()
    merged = loader.load_and_merge(paths, validate=validate)
    return parser.parse(merged, prune=False) or {}


@pytest.mark.offline
@pytest.mark.fast
def test_schema_root_and_default_config() -> None:
    cfg_path = ROOT_DIR / "config" / "config.yaml"
    parsed = _load_parsed([str(cfg_path)], validate=True)
    assert isinstance(parsed, dict)
    assert isinstance(parsed.get("sshd"), dict)
    assert ConfigChecker().run([str(cfg_path)], quiet=True) == 0


@pytest.mark.offline
@pytest.mark.fast
def test_legacy_sshd_deny_rejected(write_yaml: Callable[[str, str], Path]) -> None:
    bad_cfg = write_yaml(
        "legacy.yaml",
        """
version: 2
sshd:
  deny: ALL
""",
    )
    with pytest.raises((ValueError, ConfigValidationError)):
        _load_parsed([str(bad_cfg)], validate=True)


@pytest.mark.offline
@pytest.mark.fast
def test_keyword_networks(
    write_yaml: Callable[[str, str], Path],
    build_stack: Callable[[Path], tuple[Any, ...]],
) -> None:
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
    assert cfg.networks["corp-lan"] == ["2001:db8:10::/48", "198.51.100.0/24"]
    assert (
        matcher.matches_token(ipaddress.ip_address("2001:db8:10::5"), "corp-lan")
        is True
    )
    assert (
        matcher.matches_token(ipaddress.ip_address("198.51.100.42"), "corp-lan") is True
    )
    assert (
        matcher.matches_token(ipaddress.ip_address("10.0.0.1"), "builtin-priv") is True
    )
    assert (
        matcher.matches_token(ipaddress.ip_address("93.184.216.34"), "corp-lan")
        is False
    )


@pytest.mark.offline
@pytest.mark.fast
def test_keyword_endpoints(
    write_yaml: Callable[[str, str], Path],
    build_stack: Callable[[Path], tuple[Any, ...]],
) -> None:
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
    _cfg, _matcher, resolver, _in, _out = build_stack(cfg_file)

    gate_ep = resolver.get_endpoint("gate.example.org")
    assert gate_ep is not None
    assert list(gate_ep.fingerprints) == [fp_val]

    db_ep = resolver.get_endpoint("db.internal.example.org")
    assert db_ep is not None
    assert db_ep.jump_host == "gate.example.org"


@pytest.mark.offline
@pytest.mark.fast
def test_keyword_prefer(
    write_yaml: Callable[[str, str], Path],
    build_stack: Callable[[Path], tuple[Any, ...]],
) -> None:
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
    with patch.object(
        PreferProfileResolver, "_detect_interfaces", return_value=["eth0", "wg0"]
    ):
        _cfg, _matcher, resolver, _in, _out = build_stack(cfg_file)

    with patch.object(
        resolver.prefer_resolver.interface_resolver,
        "get_egress_interface",
        return_value="wg0",
    ):
        ips_default = resolver.resolve_and_sort("dual.example.org")
        assert [str(ip) for ip in ips_default] == [
            "10.20.30.40",
            "2600:1406:bc00::1",
            "93.184.216.34",
        ]

    with patch.object(
        resolver.prefer_resolver.interface_resolver,
        "get_egress_interface",
        return_value="eth0",
    ):
        ips_eth0 = resolver.resolve_and_sort("dual.example.org")
        assert [str(ip) for ip in ips_eth0] == [
            "93.184.216.34",
            "2600:1406:bc00::1",
        ]


@pytest.mark.offline
@pytest.mark.fast
def test_keyword_geoip_db(
    tmp_path: Path,
    write_yaml: Callable[[str, str], Path],
    build_stack: Callable[[Path], tuple[Any, ...]],
) -> None:
    missing_db = tmp_path / "nonexistent-GeoLite2.mmdb"
    cfg_file = write_yaml(
        "geoip_db.yaml",
        f"""
version: 2
sshd:
  geoip_db: {missing_db}
""",
    )
    with pytest.raises(ValueError, match="GeoIP database does not exist"):
        build_stack(cfg_file)
    assert ConfigChecker().run([str(cfg_file)], quiet=True) != 0


@pytest.mark.offline
@pytest.mark.fast
def test_multi_user_privilege_isolation(write_yaml: Callable[[str, str], Path]) -> None:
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
    merged = _load_parsed([str(sys_cfg), str(usr_cfg)], validate=False)
    sshd_cfg = merged.get("sshd") or {}
    outbound_deny_hosts = ((sshd_cfg.get("outbound") or {}).get("deny") or {}).get(
        "hosts"
    ) or []
    outbound_allow_hosts = ((sshd_cfg.get("outbound") or {}).get("allow") or {}).get(
        "hosts"
    ) or []
    assert "forbidden.internal" in outbound_deny_hosts
    assert "github.com" in outbound_deny_hosts
    assert "allowed.example.org" in outbound_allow_hosts


@pytest.mark.offline
@pytest.mark.fast
def test_multi_config_colon_and_dump(write_yaml: Callable[[str, str], Path]) -> None:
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
    parser = ConfigParser()
    loader = ConfigLoader(require_jsonschema=False)
    merged = loader.load_and_merge([str(base_cfg), str(over_cfg)], validate=False)
    parsed = parser.parse(merged, prune=False)
    dumped = parser.to_yaml(parsed)
    assert "lan:" in dumped
    assert "a.example.org" in dumped
    assert "b.example.org" in dumped
