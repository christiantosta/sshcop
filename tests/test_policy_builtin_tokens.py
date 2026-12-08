##
# @file tests/test_policy_builtin_tokens.py
# @brief Unit tests for built-in network/RFC tokens in policies and config validation.
#
# SPDX-FileCopyrightText: 2026 Christian Tosta
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest

from sshcop.commands.check import ConfigChecker


@pytest.mark.offline
@pytest.mark.fast
def test_broad_rfc_tokens_forbidden_in_allow(
    write_yaml: Callable[[str, str], Path],
) -> None:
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
    rc = ConfigChecker().run([str(cfg_file)], quiet=True)
    assert rc != 0
