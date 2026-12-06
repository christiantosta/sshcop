# -*- coding: utf-8 -*-
## @file config.py
#  @brief Secure configuration loader, merger, and schema validator for sshcop.
#
#  SPDX-FileCopyrightText: 2026 Christian Tosta
#  SPDX-License-Identifier: GPL-3.0-only

import copy
import glob
import json
import os
import stat
import sys
import yaml

from sshcop import _, SCHEMA_PATH, SYSTEM_CONFIG_DIR
from sshcop.audit import AuditLogger

MAX_CONFIG_SIZE = 1048576  # 1 MiB

DEFAULT_CONFIG: dict = {
    "networks": {},
    "endpoints": {},
    "prefer": {
        "default": ["rfc4193", "rfc1918", "ipv6", "ipv4", "!rfc6598"],
        "tailscale0": ["rfc6598", "ipv6", "ipv4"],
    },
    "inbound": {
        "deny": {
            "interfaces": [],
            "hosts": [],
            "networks": [],
            "ranges": [],
            "geoip": [],
            "users": ['root', 'nobody'],
        },
        "allow": {
            "interfaces": [],
            "hosts": [],
            "networks": [],
            "ranges": [],
            "geoip": [],
            "users": [ "@wheel", "@sudo" ],
        },
    },
    "outbound": {
        "deny": {
            "interfaces": [],
            "hosts": [],
            "networks": [],
            "ranges": [],
            "geoip": [],
            "fingerprints": [],
        },
        "allow": {
            "interfaces": [],
            "hosts": [],
            "networks": [],
            "ranges": ["0.0.0.0/0", "::/0"],
            "geoip": [],
            "fingerprints": [],
        },
    },
}


def _deep_merge_lists(base_list, override_list):
    """Merge lists where entries prefixed with '!' remove items from base_list."""
    result = list(base_list)
    for item in override_list:
        if isinstance(item, str) and item.startswith("!"):
            target = item[1:]
            result = [x for x in result if x != target]
        elif item not in result:
            result.append(item)
    return result


def _merge_dicts(base, override, replace_lists=False):
    """Deep merge override dict into base dict supporting '!' list negations and null-safe defaults."""
    if not override:
        return copy.deepcopy(base)

    merged = copy.deepcopy(base)
    for key, val in override.items():
        if val is None:
            if key not in merged:
                merged[key] = {}
            continue

        if key not in merged:
            merged[key] = copy.deepcopy(val)
        elif isinstance(merged[key], dict) and isinstance(val, dict):
            child_replace = replace_lists or (key == "allow")
            merged[key] = _merge_dicts(merged[key], val, replace_lists=child_replace)
        elif isinstance(merged[key], list) and isinstance(val, list):
            if replace_lists:
                merged[key] = copy.deepcopy(val)
            else:
                merged[key] = _deep_merge_lists(merged[key], val)
        else:
            merged[key] = copy.deepcopy(val)
    return merged


def _normalize_prefer(prefer_raw):
    """Normalize sshd.prefer into a dict mapping interface name (or 'default') to rule list."""
    if not prefer_raw:
        return {}
    if isinstance(prefer_raw, list):
        return {"default": list(prefer_raw)}
    if isinstance(prefer_raw, dict):
        normalized = {}
        for iface, rules in prefer_raw.items():
            if isinstance(rules, list):
                normalized[str(iface)] = list(rules)
        return normalized
    return {}


def _prune_empty(obj):
    """Recursively strip empty lists, empty dicts, and None values for clean YAML dump."""
    if isinstance(obj, dict):
        cleaned = {}
        for k, v in obj.items():
            pruned = _prune_empty(v)
            if pruned is not None and pruned != {} and pruned != []:
                cleaned[k] = pruned
        return cleaned
    if isinstance(obj, list):
        cleaned_list = [_prune_empty(x) for x in obj]
        return [x for x in cleaned_list if x is not None and x != {} and x != []]
    return obj


class Config:
    def __init__(self, config_path=None, load_user_config=True, audit_logger=None):
        self.audit = audit_logger or AuditLogger()
        self.default_sys_path = os.path.join(SYSTEM_CONFIG_DIR, "config.yaml")
        self.custom_paths = self._parse_config_paths(config_path)
        self.config_path = self.custom_paths[0] if self.custom_paths else self.default_sys_path
        self.load_user_config = load_user_config
        self.loaded_files = []
        self.sshd = copy.deepcopy(DEFAULT_CONFIG)
        self._load()

    @staticmethod
    def _parse_config_paths(config_path):
        if not config_path:
            return []
        raw_items = [config_path] if isinstance(config_path, str) else list(config_path)
        paths = []
        for item in raw_items:
            for part in str(item).split(":"):
                part = part.strip()
                if part:
                    paths.append(os.path.expanduser(part))
        return paths

    def _validate_schema(self, raw_doc):
        try:
            import jsonschema
        except ImportError:
            return

        if not SCHEMA_PATH or not os.path.isfile(SCHEMA_PATH):
            return

        with open(SCHEMA_PATH, "r", encoding="utf-8") as fh:
            schema = json.load(fh)
        jsonschema.validate(instance=raw_doc, schema=schema)

    def _validate_and_read_yaml(self, path, is_system=True):
        try:
            st = os.stat(path)
        except OSError as exc:
            self.audit.error(f"Cannot stat configuration file {path}: {exc}")
            print(
                _("Error: Cannot access configuration file '{path}': {err}").format(
                    path=path, err=exc
                ),
                file=sys.stderr,
            )
            sys.exit(1)

        if not stat.S_ISREG(st.st_mode):
            self.audit.error(f"Configuration path {path} is not a regular file")
            print(
                _("Error: Configuration '{path}' is not a regular file.").format(
                    path=path
                ),
                file=sys.stderr,
            )
            sys.exit(1)

        if st.st_size > MAX_CONFIG_SIZE:
            self.audit.error(
                f"Configuration file {path} exceeds size limit ({st.st_size} > {MAX_CONFIG_SIZE})"
            )
            print(
                _("Error: Configuration '{path}' exceeds 1 MiB size limit.").format(
                    path=path
                ),
                file=sys.stderr,
            )
            sys.exit(1)

        is_default_sys = (
            os.path.abspath(path) == os.path.abspath(self.default_sys_path)
            or os.path.abspath(path).startswith(
                os.path.abspath(os.path.join(SYSTEM_CONFIG_DIR, "conf.d")) + os.sep
            )
        )

        if is_default_sys:
            if st.st_uid != 0:
                self.audit.error(
                    f"Security violation: system config {path} not owned by root (uid={st.st_uid})"
                )
                print(
                    _(
                        "Security Error: System configuration '{path}' must be owned by root (UID 0)."
                    ).format(path=path),
                    file=sys.stderr,
                )
                sys.exit(1)
            if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                self.audit.error(
                    f"Security violation: system config {path} has insecure permissions {oct(st.st_mode)}"
                )
                print(
                    _(
                        "Security Error: System configuration '{path}' must not be group/world writable."
                    ).format(path=path),
                    file=sys.stderr,
                )
                sys.exit(1)
        elif is_system:
            uid = os.getuid()
            if st.st_uid not in (0, uid):
                self.audit.error(
                    f"Security violation: custom config {path} not owned by root or current user (uid={st.st_uid})"
                )
                print(
                    _(
                        "Security Error: Configuration '{path}' must be owned by root or current user."
                    ).format(path=path),
                    file=sys.stderr,
                )
                sys.exit(1)
            if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                self.audit.error(
                    f"Security violation: custom config {path} has insecure permissions {oct(st.st_mode)}"
                )
                print(
                    _(
                        "Security Error: Configuration '{path}' must not be group/world writable."
                    ).format(path=path),
                    file=sys.stderr,
                )
                sys.exit(1)
        else:
            uid = os.getuid()
            if st.st_uid != uid:
                self.audit.warning(
                    f"Ignoring user config {path}: owner uid {st.st_uid} != current uid {uid}"
                )
                return None
            if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                self.audit.warning(
                    f"Ignoring user config {path}: insecure permissions {oct(st.st_mode)}"
                )
                return None

        try:
            with open(path, "r", encoding="utf-8") as fh:
                data = yaml.safe_load(fh)
        except Exception as exc:
            self.audit.error(f"YAML parse error in {path}: {exc}")
            print(
                _("Error: Failed to parse YAML in '{path}': {err}").format(
                    path=path, err=exc
                ),
                file=sys.stderr,
            )
            sys.exit(1)

        if data is None:
            return {}

        if not isinstance(data, dict):
            self.audit.error(f"Root YAML structure in {path} must be a mapping")
            print(
                _("Error: Root YAML structure in '{path}' must be a mapping.").format(
                    path=path
                ),
                file=sys.stderr,
            )
            sys.exit(1)

        sshd_sec = data.get("sshd")
        if sshd_sec is None:
            return {}
        if not isinstance(sshd_sec, dict):
            self.audit.error(f"'sshd' key in {path} must be a mapping")
            raise ValueError(
                _("Error: 'sshd' key in '{path}' must be a mapping.").format(path=path)
            )

        if "deny" in sshd_sec:
            self.audit.error(
                f"Legacy v1 'sshd.deny' key detected in {path}; v2 schema required"
            )
            raise ValueError(
                _(
                    "Error: Legacy 'sshd.deny' key found in '{path}'. "
                    "Migrate to v2 schema ('sshd.inbound' and 'sshd.outbound')."
                ).format(path=path)
            )

        if "prefer" in sshd_sec:
            sshd_sec = copy.deepcopy(sshd_sec)
            sshd_sec["prefer"] = _normalize_prefer(sshd_sec["prefer"])

        return sshd_sec

    def _load(self):
        if self.custom_paths:
            merged = copy.deepcopy(DEFAULT_CONFIG)
            for path in self.custom_paths:
                part_data = self._validate_and_read_yaml(path, is_system=True)
                self.loaded_files.append(path)
                merged = _merge_dicts(merged, part_data)
            self.sshd = merged
            return

        sys_data = copy.deepcopy(DEFAULT_CONFIG)
        base_file_data = self._validate_and_read_yaml(self.default_sys_path, is_system=True)
        self.loaded_files.append(self.default_sys_path)
        sys_data = _merge_dicts(sys_data, base_file_data)

        # Load drop-in snippets when using the default system config path
        conf_d_dir = os.path.join(SYSTEM_CONFIG_DIR, "conf.d")
        if os.path.isdir(conf_d_dir):
            for snippet in sorted(glob.glob(os.path.join(conf_d_dir, "*.yaml"))):
                if os.path.isfile(snippet):
                    snip_data = self._validate_and_read_yaml(snippet, is_system=True)
                    self.loaded_files.append(snippet)
                    sys_data = _merge_dicts(sys_data, snip_data)

        self.sshd = sys_data

        # Load optional user-level overrides (~/.config/sshcop/config.yaml) only for default system config
        if self.load_user_config:
            xdg_cfg = os.environ.get("XDG_CONFIG_HOME") or os.path.join(
                os.path.expanduser("~"), ".config"
            )
            user_cfg_path = os.path.join(xdg_cfg, "sshcop", "config.yaml")
            if os.path.isfile(user_cfg_path):
                user_data = self._validate_and_read_yaml(user_cfg_path, is_system=False)
                if user_data:
                    self._apply_user_layer(user_data, user_cfg_path)

    def _apply_user_layer(self, user_data, source_path=None):
        """Merge user overrides into self.sshd while preventing relaxation of system security policies."""
        if not user_data or not isinstance(user_data, dict):
            return

        merged = copy.deepcopy(self.sshd)

        # User may extend named networks or static endpoints, but cannot overwrite system ones
        for section in ("networks", "endpoints"):
            if section in user_data and isinstance(user_data[section], dict):
                merged.setdefault(section, {})
                for k, v in user_data[section].items():
                    if k not in merged[section]:
                        merged[section][k] = copy.deepcopy(v)

        # User may refine outbound policies within system boundaries
        if "outbound" in user_data and isinstance(user_data["outbound"], dict):
            u_out = user_data["outbound"]
            merged.setdefault("outbound", {})
            if "deny" in u_out and isinstance(u_out["deny"], dict):
                merged["outbound"]["deny"] = _merge_dicts(
                    merged["outbound"].get("deny", {}), u_out["deny"]
                )
            if "allow" in u_out and isinstance(u_out["allow"], dict):
                sanitized_allow = {}
                for k, v in u_out["allow"].items():
                    if isinstance(v, list):
                        sanitized_allow[k] = [
                            x
                            for x in v
                            if not (isinstance(x, str) and x.startswith("!"))
                        ]
                if sanitized_allow:
                    merged["outbound"]["allow"] = sanitized_allow

        # User may customize prefer rules per interface
        if "prefer" in user_data and isinstance(user_data["prefer"], dict):
            merged.setdefault("prefer", {})
            for iface, rules in user_data["prefer"].items():
                if iface not in merged["prefer"]:
                    merged["prefer"][iface] = list(rules)
                else:
                    merged["prefer"][iface] = _deep_merge_lists(
                        merged["prefer"][iface], rules
                    )

        self.sshd = merged
        if source_path and source_path not in self.loaded_files:
            self.loaded_files.append(source_path)

    @property
    def networks(self):
        return self.sshd.get("networks") or {}

    @property
    def prefer(self):
        return self.sshd.get("prefer") or {}

    @property
    def inbound(self):
        return self.sshd.get("inbound") or {}

    @property
    def outbound(self):
        return self.sshd.get("outbound") or {}

    @property
    def endpoints(self):
        return self.sshd.get("endpoints") or {}

    @property
    def geoip_db(self):
        return self.sshd.get("geoip_db")

    def get_raw(self):
        return {"sshd": self.sshd}

    def dump_yaml(self):
        pruned_sshd = _prune_empty(self.sshd)
        return yaml.safe_dump({"sshd": pruned_sshd}, sort_keys=False, allow_unicode=True)

    def get_sshd(self):
        return self.sshd

    def get_networks(self):
        return self.networks

    def get_prefer(self):
        return self.prefer

    def get_inbound(self):
        return self.inbound

    def get_outbound(self):
        return self.outbound

    def get_endpoints(self):
        return self.endpoints

    def get_geoip_db(self):
        return self.geoip_db
