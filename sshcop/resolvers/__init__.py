##
# @file sshcop/resolvers/__init__.py
# @brief System, DNS/FCrDNS, interface preference, and GeoIP resolvers for sshcop.
#
# SPDX-FileCopyrightText: 2026 Christian Tosta
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

from sshcop.resolvers.dns import DnsResolver
from sshcop.resolvers.endpoint import EndpointResolver
from sshcop.resolvers.geoip import GEOIP_DB_PATH, GeoIPResolver
from sshcop.resolvers.interface import InterfaceResolver
from sshcop.resolvers.prefer import PreferProfileResolver

__all__ = [
    "GEOIP_DB_PATH",
    "DnsResolver",
    "EndpointResolver",
    "GeoIPResolver",
    "InterfaceResolver",
    "PreferProfileResolver",
]
