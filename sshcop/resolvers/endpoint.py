##
# @file sshcop/resolvers/endpoint.py
# @brief Endpoint normalization, lookup, and per-endpoint usedns policy resolver.
#
# SPDX-FileCopyrightText: 2026 Christian Tosta
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from sshcop.entities import EndpointEntity


class EndpointResolver:
    """Normalizes configured endpoints and resolves static addresses and usedns flags."""

    def __init__(self, endpoints: Mapping[str, Any] | None = None) -> None:
        self.endpoints: dict[str, EndpointEntity] = {}
        self._usedns_map: dict[str, bool] = {}

        if isinstance(endpoints, Mapping):
            normalized = self.normalize_endpoints(endpoints)
            for key, cfg in normalized.items():
                ep_obj = endpoints.get(key)
                if isinstance(ep_obj, EndpointEntity):
                    entity = ep_obj
                else:
                    entity = EndpointEntity(
                        name=key,
                        addresses=cfg.get("addresses"),
                        jump_host=cfg.get("jump_host"),
                        fingerprints=cfg.get("fingerprints"),
                    )
                self.endpoints[entity.name] = entity
                self._usedns_map[entity.name] = cfg["usedns"]

    @staticmethod
    def _parse_usedns(raw_val: Any, has_addresses: bool) -> bool:
        if isinstance(raw_val, bool):
            return raw_val
        if isinstance(raw_val, str):
            low = raw_val.strip().lower()
            if low in ("true", "1", "yes", "on"):
                return True
            if low in ("false", "0", "no", "off"):
                return False
        return not has_addresses

    @staticmethod
    def _clean_str_list(values: Any) -> list[str]:
        if not isinstance(values, (list, tuple, set)):
            return []
        return [str(v).strip() for v in values if isinstance(v, str) and v.strip()]

    @classmethod
    def normalize_endpoints(
        cls, raw_endpoints: Mapping[str, Any] | None
    ) -> dict[str, dict[str, Any]]:
        """Normalize endpoint definitions including usedns boolean flag."""
        if not isinstance(raw_endpoints, Mapping):
            return {}

        normalized: dict[str, dict[str, Any]] = {}
        for name, ep in raw_endpoints.items():
            key = str(name).strip().rstrip(".").lower()
            if not key:
                continue

            if isinstance(ep, EndpointEntity):
                addrs = [
                    str(a).strip() for a in (ep.addresses or ()) if str(a).strip()
                ]
                item: dict[str, Any] = {"usedns": cls._parse_usedns(None, bool(addrs))}
                if addrs:
                    item["addresses"] = addrs
                if ep.jump_host:
                    item["jump_host"] = ep.jump_host
                fps = cls._clean_str_list(ep.fingerprints)
                if fps:
                    item["fingerprints"] = fps
                normalized[key] = item
                continue

            if not isinstance(ep, Mapping):
                continue

            addrs = cls._clean_str_list(ep.get("addresses"))
            raw_usedns = ep.get("usedns") if "usedns" in ep else ep.get("use_dns")
            item = {"usedns": cls._parse_usedns(raw_usedns, bool(addrs))}
            if addrs:
                item["addresses"] = addrs

            jump = ep.get("jump_host") or ep.get("jump")
            if isinstance(jump, str) and jump.strip():
                item["jump_host"] = jump.strip()

            fps = cls._clean_str_list(ep.get("fingerprints"))
            if fps:
                item["fingerprints"] = fps

            normalized[key] = item

        return normalized

    def get_endpoint(self, hostname: str | None) -> EndpointEntity | None:
        if not hostname or not isinstance(hostname, str):
            return None
        clean = hostname.strip().rstrip(".").lower()
        return self.endpoints.get(clean)

    def uses_dns(self, hostname: str | None) -> bool:
        if not hostname or not isinstance(hostname, str):
            return True
        clean = hostname.strip().rstrip(".").lower()
        if clean in self._usedns_map:
            return self._usedns_map[clean]
        return True

    def addresses_for(self, hostname: str | None) -> list[Any]:
        ep = self.get_endpoint(hostname)
        if not ep:
            return []
        return list(ep.addresses or ())
