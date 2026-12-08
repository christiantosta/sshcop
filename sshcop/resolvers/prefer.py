##
# @file sshcop/resolvers/prefer.py
# @brief Preference profile normalizer, active-interface filter, and rule selector.
#
# SPDX-FileCopyrightText: 2026 Christian Tosta
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Mapping
from typing import Any

from sshcop.builtins.prefer import BUILTIN_PREFER_PROFILES, DEFAULT_PREFER
from sshcop.entities import InterfaceEntity
from sshcop.resolvers.interface import InterfaceResolver

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


class PreferProfileResolver:
    """Resolves and normalizes preference profiles against active host interfaces."""

    def __init__(
        self,
        profiles: Mapping[str, Any] | None = None,
        interface_resolver: InterfaceResolver | None = None,
    ) -> None:
        self.interface_resolver = interface_resolver or InterfaceResolver()
        self.profiles: dict[str, dict[str, list[str]]] = self.normalize_profiles(
            profiles,
            interface_resolver=self.interface_resolver,
        )
        default_entry = self.profiles.get("default") or {}
        self._default_rules: list[str] = list(
            default_entry.get("rules") or DEFAULT_PREFER["rules"]
        )
        self._compiled: list[tuple[str, InterfaceEntity, list[str]]] = []

        for name, cfg in self.profiles.items():
            if str(name) == "default" or not isinstance(cfg, dict):
                continue
            ifaces = cfg.get("interfaces") or []
            rules = cfg.get("rules") or []
            matcher = InterfaceEntity(ifaces)
            clean_rules = [
                str(r).strip() for r in rules if isinstance(r, str) and r.strip()
            ]
            if matcher.patterns and clean_rules:
                self._compiled.append((str(name), matcher, clean_rules))

        self._compiled.sort(key=lambda item: any("*" in p for p in item[1].patterns))

    @staticmethod
    def _detect_interfaces(
        interface_resolver: InterfaceResolver | None = None,
    ) -> list[str]:
        resolver = interface_resolver or InterfaceResolver()
        if hasattr(resolver, "list_interfaces") and callable(resolver.list_interfaces):
            return list(resolver.list_interfaces() or [])
        if hasattr(resolver, "_load_local_interfaces") and callable(
            resolver._load_local_interfaces
        ):
            local_map = resolver._load_local_interfaces() or {}
            return sorted({iface for iface in local_map.values() if iface})
        return []

    @classmethod
    def normalize_profiles(
        cls,
        raw_prefer: Mapping[str, Any] | None,
        available_interfaces: Iterable[str] | None = None,
        interface_resolver: InterfaceResolver | None = None,
    ) -> dict[str, dict[str, list[str]]]:
        """Normalize prefer entries and drop profiles whose interfaces do not exist."""
        source: Mapping[str, Any] = (
            raw_prefer
            if isinstance(raw_prefer, Mapping) and raw_prefer
            else BUILTIN_PREFER_PROFILES
        )

        raw_ifaces = (
            available_interfaces
            if available_interfaces is not None
            else cls._detect_interfaces(interface_resolver=interface_resolver)
        )
        avail_set = {
            str(iface).strip()
            for iface in (raw_ifaces or [])
            if isinstance(iface, str) and iface.strip()
        }

        profiles: dict[str, dict[str, list[str]]] = {}
        for name, entry in source.items():
            key = str(name).strip()
            if not key:
                continue

            if isinstance(entry, Mapping):
                iface_list = [
                    str(i).strip()
                    for i in (entry.get("interfaces") or [])
                    if isinstance(i, str) and i.strip()
                ]
                rules = [
                    str(r).strip()
                    for r in (entry.get("rules") or [])
                    if isinstance(r, str) and r.strip()
                ]
            elif isinstance(entry, list):
                iface_list = ["*"] if key == "default" else [key]
                rules = [
                    str(r).strip() for r in entry if isinstance(r, str) and r.strip()
                ]
            else:
                continue

            if key == "default" and not iface_list:
                iface_list = ["*"]

            if (
                avail_set
                and "*" not in iface_list
                and not any(iface in avail_set for iface in iface_list)
            ):
                continue

            profiles[key] = {
                "interfaces": iface_list,
                "rules": rules,
            }

        return profiles

    def rules_for_ip(self, ip_obj: IPAddress) -> list[str]:
        iface = self.interface_resolver.get_egress_interface(ip_obj)
        if iface:
            for _name, matcher, rules in self._compiled:
                if matcher.matches(iface):
                    return list(rules)
        return list(self._default_rules)
