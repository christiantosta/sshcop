# -*- coding: utf-8 -*-
## @file tests/conftest.py
#  @brief Shared pytest fixtures and helpers for sshcop v2 test suites.
#
#  SPDX-FileCopyrightText: 2026 Christian Tosta
#  SPDX-License-Identifier: GPL-3.0-only

from pathlib import Path
import pytest

from sshcop.config import Config
from sshcop.networks import NetworkMatcher
from sshcop.resolver import HostResolver
from sshcop.policies.inbound import InboundPolicy
from sshcop.policies.outbound import OutboundProxy

ROOT_DIR = Path(__file__).resolve().parent.parent


@pytest.fixture
def write_yaml(tmp_path: Path):
    def _writer(name: str, content: str) -> Path:
        p = tmp_path / name
        p.write_text(content, encoding="utf-8")
        return p

    return _writer


@pytest.fixture
def build_stack():
    def _builder(cfg_path: Path):
        cfg = Config(str(cfg_path), load_user_config=False)
        matcher = NetworkMatcher(cfg.networks)
        resolver = HostResolver(
            matcher,
            prefer_rules=cfg.prefer,
            endpoints=cfg.endpoints,
        )
        inbound = InboundPolicy(cfg, matcher, resolver)
        outbound = OutboundProxy(cfg, matcher, resolver)
        return cfg, matcher, resolver, inbound, outbound

    return _builder

