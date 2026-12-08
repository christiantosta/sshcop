##
# @file sshcop/entities/geoip.py
# @brief ISO country code selector entity for SSHCop GeoIP policies.
#
# SPDX-FileCopyrightText: 2026 Christian Tosta
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import re
from collections.abc import Iterable

ISO_COUNTRY_RE: re.Pattern[str] = re.compile(r"^[a-zA-Z]{2}$")


class GeoIPEntity:
    """ISO 3166-1 alpha-2 country code matcher for inbound and outbound rules.

    In the SSHCop context, GeoIP entities express geographic allow/deny
    criteria (such as ``BR`` or ``US``) evaluated against resolved country codes.
    Database lookup itself is delegated to ``resolvers/`` so entities remain pure
    and easily unit-tested.
    """

    def __init__(self, countries: Iterable[str] | None = None) -> None:
        normalized: list[str] = []
        for code in countries or ():
            if not isinstance(code, str):
                continue
            clean = code.strip().lower()
            if ISO_COUNTRY_RE.match(clean) and clean not in normalized:
                normalized.append(clean)
        self.countries: tuple[str, ...] = tuple(normalized)

    def matches(self, country_iso: str | None) -> bool:
        if not self.countries or not country_iso or not isinstance(country_iso, str):
            return False
        return country_iso.strip().lower() in self.countries
