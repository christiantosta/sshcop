# -*- coding: utf-8 -*-
## @file tests/test_policy_builtin_tokens.py
#  @brief Unit tests enforcing RFC private network token restrictions in allow policies.
#
#  SPDX-FileCopyrightText: 2026 Christian Tosta
#  SPDX-License-Identifier: GPL-3.0-only

import ipaddress
import pytest

from sshcop.commands.check import ConfigChecker


@pytest.mark.offline
@pytest.mark.fast
def test_broad_rfc_tokens_forbidden_in_allow(write_yaml, build_stack) -> None:
    cfg_file = write_yaml(
        "rfc_allow.yaml",
        """
version: 2
sshd:
  inbound:
    allow:
      ranges:
        - rfc1918
  outbound:
    allow:
      ranges:
        - rfc4193
""",
    )
    cfg, matcher, _res, _in, _out = build_stack(cfg_file)
    checker = ConfigChecker(cfg, matcher)

    assert not checker.validate()
    assert any("inbound.allow.ranges" in err and "rfc1918" in err for err in checker.errors)
    assert any("outbound.allow.ranges" in err and "rfc4193" in err for err in checker.errors)

    lan_ip = ipaddress.ip_address("192.168.1.50")
    assert matcher.matches_any(lan_ip, ["rfc1918"], allow_rfc_tokens=True) is True
    assert matcher.matches_any(lan_ip, ["rfc1918"], allow_rfc_tokens=False) is False
