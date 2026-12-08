##
# @file tests/conftest.py
# @brief Shared pytest fixtures and helpers for sshcop v2/v2.1 test suites.
#
# SPDX-FileCopyrightText: 2026 Christian Tosta
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from sshcop.config import ConfigLoader, ConfigParser
from sshcop.entities import IpTokenMatcher
from sshcop.policies.inbound import InboundPolicy
from sshcop.policies.outbound import OutboundProxy
from sshcop.resolvers import (
    DnsResolver,
    GeoIPResolver,
    InterfaceResolver,
    PreferProfileResolver,
)

ROOT_DIR = Path(__file__).resolve().parent.parent


@pytest.fixture
def write_yaml(tmp_path: Path) -> Callable[[str, str], Path]:
    def _writer(name: str, content: str) -> Path:
        p = tmp_path / name
        p.write_text(content, encoding="utf-8")
        return p

    return _writer


@pytest.fixture
def build_stack() -> Callable[[Path], tuple[Any, ...]]:
    def _builder(cfg_path: Path) -> tuple[Any, ...]:
        loader = ConfigLoader(require_jsonschema=False)
        parser = ConfigParser()
        merged = loader.load_and_merge([str(cfg_path)], validate=False)
        parsed = parser.parse(merged, prune=False) or {}
        sshd_cfg = parsed.get("sshd") or {}

        cfg = SimpleNamespace(
            parsed=parsed,
            sshd=sshd_cfg,
            geoip_db=sshd_cfg.get("geoip_db"),
            networks=sshd_cfg.get("networks") or {},
            endpoints=sshd_cfg.get("endpoints") or {},
            prefer=sshd_cfg.get("prefer") or {},
            inbound=sshd_cfg.get("inbound") or {},
            outbound=sshd_cfg.get("outbound") or {},
        )
        matcher = IpTokenMatcher(custom_networks=cfg.networks)
        iface_resolver = InterfaceResolver()
        prefer_resolver = PreferProfileResolver(
            profiles=cfg.prefer,
            interface_resolver=iface_resolver,
        )
        resolver = DnsResolver(
            matcher=matcher,
            prefer_resolver=prefer_resolver,
            endpoints=cfg.endpoints,
        )
        geoip_resolver = GeoIPResolver(db_path=cfg.geoip_db)
        inbound = InboundPolicy(
            cfg,
            matcher,
            resolver,
            geoip_resolver=geoip_resolver,
            interface_resolver=iface_resolver,
        )
        outbound = OutboundProxy(
            cfg,
            matcher,
            resolver,
            geoip_resolver=geoip_resolver,
            interface_resolver=iface_resolver,
        )
        return cfg, matcher, resolver, inbound, outbound

    return _builder
