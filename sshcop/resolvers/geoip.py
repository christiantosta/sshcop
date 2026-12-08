##
# @file sshcop/resolvers/geoip.py
# @brief MaxMind GeoLite2 country database lookup resolver.
#
# SPDX-FileCopyrightText: 2026 Christian Tosta
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import ipaddress
import os
import sysconfig
from collections.abc import Iterable

import geoip2.database

from sshcop.entities import GeoIPEntity

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

_DATA_PREFIX: str = sysconfig.get_path("data") or "/usr"
_DEFAULT_GEOIP_DB: str = os.path.join(
    _DATA_PREFIX, "share", "GeoIP", "GeoLite2-Country.mmdb"
)
if not os.path.isfile(_DEFAULT_GEOIP_DB):
    _DEFAULT_GEOIP_DB = os.path.join("/usr", "share", "GeoIP", "GeoLite2-Country.mmdb")

GEOIP_DB_PATH: str = os.environ.get("SSHCOP_GEOIP_DB") or _DEFAULT_GEOIP_DB


class GeoIPResolver:
    """Resolves IP addresses to ISO country codes using a GeoLite2 Country database."""

    def __init__(self, db_path: str | os.PathLike[str] | None = None) -> None:
        self.db_path: str = os.fspath(db_path) if db_path is not None else GEOIP_DB_PATH

    def lookup_country(self, ip_obj: IPAddress) -> str | None:
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local:
            return None
        try:
            with geoip2.database.Reader(self.db_path) as reader:
                response = reader.country(str(ip_obj))
                iso = (response.country.iso_code or "").lower()
                return iso or None
        except (OSError, ValueError, geoip2.errors.GeoIP2Error):
            return None

    def matches_any(self, ip_obj: IPAddress, countries: Iterable[str] | None) -> bool:
        entity = GeoIPEntity(countries)
        if not entity.countries:
            return False
        iso = self.lookup_country(ip_obj)
        return entity.matches(iso) if iso else False

    def check_allowed(
        self, ip_obj: IPAddress, allowed_countries: Iterable[str] | None
    ) -> bool:
        if not allowed_countries:
            return True
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local:
            return True
        return self.matches_any(ip_obj, allowed_countries)
