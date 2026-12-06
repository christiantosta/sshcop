# -*- coding: utf-8 -*-
## @file commands/check.py
#  @brief Configuration syntax, JSON Schema, CIDR, token, fingerprint, and GeoIP validator (--check, v2).
#
#  SPDX-FileCopyrightText: 2026 Christian Tosta
#  SPDX-License-Identifier: GPL-3.0-only

import os
import json
import ipaddress
import yaml
from sshcop import _, SCHEMA_PATH
from sshcop.networks import (
    BUILTIN_NETWORKS,
    DISALLOWED_ALLOW_TOKENS,
    is_valid_hostname_pattern,
)
from sshcop.policies.outbound import SAFE_HOST_RE, KEY_TYPE_NORMALIZE
from sshcop.resolver import GEOIP_DB_PATH

VALID_TOKENS = set(BUILTIN_NETWORKS.keys()) | {"ipv4", "ipv6", "ipv4_only", "ipv6_only", "special"}
ALLOWED_KEY_ALGOS = set(KEY_TYPE_NORMALIZE.keys())

def _load_json_schema():
    if SCHEMA_PATH and os.path.isfile(SCHEMA_PATH):
        try:
            with open(SCHEMA_PATH, "r", encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            return None
    return None


class ConfigChecker:
    def __init__(self, config, matcher):
        self.config = config
        self.matcher = matcher
        self.errors = []

    def _is_valid_token_or_cidr(self, token):
        if not isinstance(token, str) or not token.strip():
            return False
        t = token.lower().strip()
        if t in VALID_TOKENS or t in self.matcher.custom_networks:
            return True
        try:
            ipaddress.ip_network(t, strict=False)
            return True
        except ValueError:
            return False

    @staticmethod
    def _is_valid_endpoint_host(host):
        if not isinstance(host, str):
            return False
        h = host.strip()
        if not h or h.startswith("-") or "*" in h or h.startswith("."):
            return False
        return bool(SAFE_HOST_RE.match(h))

    @staticmethod
    def _is_valid_bound_fingerprint(entry):
        if not isinstance(entry, str):
            return False
        raw = entry.strip()
        if ":SHA256:" not in raw:
            return False
        algo, rest = raw.split(":SHA256:", 1)
        if algo.lower().strip() not in ALLOWED_KEY_ALGOS:
            return False
        return len(rest) in (43, 44)

    def _validate_against_json_schema(self):
        schema = _load_json_schema()
        if not schema:
            return
        try:
            import jsonschema
        except ImportError:
            return

        for fpath in self.config.loaded_files:
            try:
                with open(fpath, "r", encoding="utf-8") as f:
                    doc = yaml.safe_load(f)
                if doc is None:
                    continue
                jsonschema.validate(instance=doc, schema=schema)
            except jsonschema.ValidationError as exc:
                loc = ".".join(str(p) for p in exc.absolute_path) or "root"
                self.errors.append(
                    _("Schema error in {path} ({loc}): {msg}").format(
                        path=fpath, loc=loc, msg=exc.message
                    )
                )
            except Exception as exc:
                self.errors.append(
                    _("Failed validating schema for {path}: {err}").format(path=fpath, err=exc)
                )

    def validate(self):
        self._validate_against_json_schema()

        # 1. Validate named networks
        for name, cidrs in self.config.networks.items():
            if not isinstance(cidrs, list):
                self.errors.append(_("networks.{name}: must be a list of CIDRs.").format(name=name))
                continue
            for cidr in cidrs:
                try:
                    ipaddress.ip_network(str(cidr).strip(), strict=False)
                except ValueError:
                    self.errors.append(
                        _("networks.{name}: invalid CIDR '{cidr}'.").format(name=name, cidr=cidr)
                    )

        # 2. Validate endpoints
        for host, ep in self.config.endpoints.items():
            if not isinstance(ep, dict):
                self.errors.append(_("endpoints.{host}: must be a mapping.").format(host=host))
                continue
            if not self._is_valid_endpoint_host(host):
                self.errors.append(_("endpoints.{host}: invalid endpoint hostname.").format(host=host))
            for addr in (ep.get("addresses") or []):
                try:
                    ipaddress.ip_address(str(addr).strip())
                except ValueError:
                    self.errors.append(
                        _("endpoints.{host}: invalid IP address '{addr}'.").format(host=host, addr=addr)
                    )
            jump = ep.get("jump_host") or ep.get("jump")
            if jump is not None and not self._is_valid_endpoint_host(jump):
                self.errors.append(
                    _("endpoints.{host}: invalid jump_host '{jump}'.").format(host=host, jump=jump)
                )
            for fp in (ep.get("fingerprints") or []):
                if not self._is_valid_bound_fingerprint(fp):
                    self.errors.append(
                        _("endpoints.{host}: invalid fingerprint '{fp}' (expected '<algo>:SHA256:<hash>').").format(
                            host=host, fp=fp
                        )
                    )

        # 3. Validate prefer rules (per interface + default)
        for iface, rules in self.config.prefer.items():
            if not isinstance(rules, list):
                self.errors.append(_("prefer.{iface}: must be a list of rules.").format(iface=iface))
                continue
            for rule in rules:
                if not isinstance(rule, str):
                    self.errors.append(_("prefer.{iface}: rule '{rule}' must be a string.").format(iface=iface, rule=rule))
                    continue
                clean_token = rule[1:] if rule.startswith("!") else rule
                if not self._is_valid_token_or_cidr(clean_token):
                    self.errors.append(
                        _("prefer.{iface}: unknown token or invalid CIDR '{rule}'.").format(iface=iface, rule=rule)
                    )

        # 4. Validate inbound & outbound (deny / allow) rules
        geoip_used = False
        for direction, pol in (("inbound", self.config.inbound), ("outbound", self.config.outbound)):
            for action in ("deny", "allow"):
                block = pol.get(action) or {}
                prefix = f"{direction}.{action}"

                for iface in (block.get("interfaces") or []):
                    if not isinstance(iface, str) or not iface.strip():
                        self.errors.append(_("{sec}.interfaces: invalid interface '{iface}'.").format(sec=prefix, iface=iface))

                for net_name in (block.get("networks") or []):
                    if str(net_name).lower().strip() not in self.matcher.custom_networks:
                        self.errors.append(
                            _("{sec}.networks: undefined network '{net}'.").format(sec=prefix, net=net_name)
                        )

                for rng in (block.get("ranges") or []):
                    if not isinstance(rng, str):
                        self.errors.append(_("{sec}.ranges: invalid entry '{rng}'.").format(sec=prefix, rng=rng))
                        continue
                    clean_rng = rng.strip().lstrip("!").lower()
                    if action == "allow" and clean_rng in DISALLOWED_ALLOW_TOKENS:
                        self.errors.append(
                            _("{sec}.ranges: broad RFC token '{rng}' is forbidden in allow rules.").format(
                                sec=prefix, rng=rng
                            )
                        )
                    elif not self._is_valid_token_or_cidr(clean_rng):
                        self.errors.append(
                            _("{sec}.ranges: unknown token or invalid CIDR '{rng}'.").format(sec=prefix, rng=rng)
                        )

                for h in (block.get("hosts") or []):
                    if not is_valid_hostname_pattern(h):
                        self.errors.append(
                            _("{sec}.hosts: invalid hostname pattern '{h}' (use exact host or '*.domain.tld').").format(
                                sec=prefix, h=h
                            )
                        )

                if block.get("geoip"):
                    geoip_used = True

                if direction == "inbound":
                    for u in (block.get("users") or []):
                        if not isinstance(u, str) or not u.strip():
                            self.errors.append(_("{sec}.users: invalid entry '{u}'.").format(sec=prefix, u=u))
                elif block.get("users"):
                    self.errors.append(_("{sec}.users: 'users' is only valid under 'inbound'.").format(sec=prefix))

                if direction == "outbound":
                    for fp in (block.get("fingerprints") or []):
                        if not self._is_valid_bound_fingerprint(fp):
                            self.errors.append(
                                _("{sec}.fingerprints: invalid fingerprint '{fp}' (expected '<algo>:SHA256:<hash>').").format(
                                    sec=prefix, fp=fp
                                )
                            )
                elif block.get("fingerprints"):
                    self.errors.append(
                        _("{sec}.fingerprints: 'fingerprints' is only valid under 'outbound'.").format(sec=prefix)
                    )

        effective_geoip_db = self.config.geoip_db or GEOIP_DB_PATH
        if self.config.geoip_db and not os.path.isfile(self.config.geoip_db):
            self.errors.append(
                _("Configured GeoIP database '{db}' was not found.").format(db=self.config.geoip_db)
            )
        elif geoip_used and not os.path.isfile(effective_geoip_db):
            self.errors.append(
                _("GeoIP filtering is enabled, but database '{db}' was not found.").format(db=effective_geoip_db)
            )

        return len(self.errors) == 0


    def run(self):
        print(_("Loaded configuration files:"))
        for fpath in self.config.loaded_files:
            print(f"  - {fpath}")

        if self.validate():
            print(_("Configuration syntax and policies: OK"))
            return 0

        print("\n" + _("[Configuration Errors]"))
        for err in self.errors:
            print(f"  - {err}")
        return 1

