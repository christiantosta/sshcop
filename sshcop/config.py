# -*- coding: utf-8 -*-
## @file config.py
#  @brief YAML configuration loader, conf.d drop-in merger, and validator for sshcop.
#
#  SPDX-FileCopyrightText: 2026 Christian Tosta
#  SPDX-License-Identifier: GPL-3.0-only

import glob
import os
import stat
import sys
import yaml
from sshcop import _

MAX_CONFIG_SIZE = 1024 * 1024  # 1 MiB limit to prevent memory exhaustion
SYSTEM_CONFD_DIR = "/etc/sshcop/conf.d"
USER_CONFIG_PATH = os.path.expanduser("~/.config/sshcop/config.yaml")


class Config:
    def __init__(self, path="/etc/sshcop/config.yaml", load_user_config=True, confd_dir=SYSTEM_CONFD_DIR):
        self.path = path
        self.confd_dir = confd_dir
        self.strict_system = not load_user_config
        self.warnings = []
        self.loaded_files = [self.path]

        self.raw = self._load_file(self.path, verify_system_perms=self.strict_system)
        sshd_section = self.raw.get("sshd", {})
        if not isinstance(sshd_section, dict):
            raise ValueError(_("Invalid configuration: 'sshd' section must be a mapping."))
        self.sshd = dict(sshd_section)

        # 1. Merge system drop-in snippets from /etc/sshcop/conf.d/*.{yaml,yml}
        if self.confd_dir and os.path.isdir(self.confd_dir):
            self._load_confd_snippets()

        # 2. Merge user-level overrides without allowing system policies to be overwritten
        if load_user_config and os.path.isfile(USER_CONFIG_PATH):
            self.loaded_files.append(USER_CONFIG_PATH)
            user_raw = self._load_file(USER_CONFIG_PATH, verify_system_perms=False)
            user_sshd = user_raw.get("sshd", {})
            if isinstance(user_sshd, dict):
                self._merge_user_config(user_sshd)

        for warn in self.warnings:
            sys.stderr.write(f"[sshcop] WARNING: {warn}\n")

    def _load_file(self, filepath, verify_system_perms=False):
        with open(filepath, "r", encoding="utf-8") as f:
            st = os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(_("Configuration path {path} is not a regular file.").format(path=filepath))
            if verify_system_perms:
                if st.st_uid != 0 or (st.st_mode & stat.S_IWOTH):
                    raise PermissionError(
                        _("Insecure permissions or ownership on system config {path}.").format(path=filepath)
                    )
            content = f.read(MAX_CONFIG_SIZE + 1)
            if len(content.encode("utf-8")) > MAX_CONFIG_SIZE:
                raise ValueError(_("Configuration file {path} exceeds maximum allowed size.").format(path=filepath))
            data = yaml.safe_load(content) or {}
            if not isinstance(data, dict):
                raise ValueError(_("Invalid YAML root structure in {path}.").format(path=filepath))
            return data

    def _warn(self, message):
        self.warnings.append(message)

    def _load_confd_snippets(self):
        patterns = [
            os.path.join(self.confd_dir, "*.yaml"),
            os.path.join(self.confd_dir, "*.yml"),
        ]
        files = sorted({f for pat in patterns for f in glob.glob(pat) if os.path.isfile(f)})
        for snippet_path in files:
            data = self._load_file(snippet_path, verify_system_perms=self.strict_system)
            sshd_part = data.get("sshd", {})
            if not isinstance(sshd_part, dict):
                raise ValueError(_("Invalid 'sshd' section in {path}.").format(path=snippet_path))
            self.loaded_files.append(snippet_path)
            self._merge_system_snippet(sshd_part)

    def _merge_system_snippet(self, snippet_sshd):
        if "lists" in snippet_sshd and isinstance(snippet_sshd["lists"], dict):
            merged = dict(self.lists)
            merged.update(snippet_sshd["lists"])
            self.sshd["lists"] = merged

        if "endpoints" in snippet_sshd and isinstance(snippet_sshd["endpoints"], dict):
            merged = dict(self.endpoints)
            merged.update(snippet_sshd["endpoints"])
            self.sshd["endpoints"] = merged

        if "prefer" in snippet_sshd and isinstance(snippet_sshd["prefer"], (list, str)):
            self.sshd["prefer"] = snippet_sshd["prefer"]

        for policy_key in ("allow-in", "allow-out"):
            if policy_key in snippet_sshd and isinstance(snippet_sshd[policy_key], dict):
                base_policy = dict(self.sshd.get(policy_key) or {})
                for sub_k, sub_v in snippet_sshd[policy_key].items():
                    if isinstance(base_policy.get(sub_k), list) and isinstance(sub_v, list):
                        combined = list(base_policy[sub_k])
                        for item in sub_v:
                            if item not in combined:
                                combined.append(item)
                        base_policy[sub_k] = combined
                    else:
                        base_policy[sub_k] = sub_v
                self.sshd[policy_key] = base_policy

    def _merge_user_config(self, user_sshd):
        if "allow-in" in user_sshd:
            self._warn(_("'allow-in' in user config is ignored; system policy enforced."))

        if "lists" in user_sshd and isinstance(user_sshd["lists"], dict):
            merged_lists = dict(self.lists)
            for name, cidrs in user_sshd["lists"].items():
                if name in merged_lists:
                    self._warn(
                        _("Conflict in 'lists.{name}': system definition preserved.").format(name=name)
                    )
                else:
                    merged_lists[name] = cidrs
            self.sshd["lists"] = merged_lists

        if "endpoints" in user_sshd and isinstance(user_sshd["endpoints"], dict):
            merged_ep = dict(self.endpoints)
            for host, ep_data in user_sshd["endpoints"].items():
                if host in merged_ep:
                    self._warn(
                        _("Conflict in 'endpoints.{host}': system definition preserved.").format(host=host)
                    )
                else:
                    merged_ep[host] = ep_data
            self.sshd["endpoints"] = merged_ep

        if "prefer" in user_sshd and isinstance(user_sshd["prefer"], (list, str)):
            sys_prefer = [self.prefer] if isinstance(self.prefer, str) else list(self.prefer)
            usr_prefer = [user_sshd["prefer"]] if isinstance(user_sshd["prefer"], str) else list(user_sshd["prefer"])
            sys_denied = {r[1:] for r in sys_prefer if isinstance(r, str) and r.startswith("!")}

            merged_prefer = list(sys_prefer)
            for rule in usr_prefer:
                if not isinstance(rule, str) or rule in merged_prefer:
                    continue
                if rule in sys_denied:
                    self._warn(
                        _("Conflict in 'prefer': user rule '{rule}' conflicts with system negation '!{rule}'.").format(
                            rule=rule
                        )
                    )
                    continue
                merged_prefer.append(rule)
            self.sshd["prefer"] = merged_prefer

        if "allow-out" in user_sshd and isinstance(user_sshd["allow-out"], dict):
            merged_out = dict(self.allow_out)
            for key, usr_val in user_sshd["allow-out"].items():
                sys_val = merged_out.get(key)
                if not sys_val:
                    merged_out[key] = usr_val
                else:
                    self._warn(
                        _("Conflict in 'allow-out.{key}': system policy cannot be overridden.").format(key=key)
                    )
            self.sshd["allow-out"] = merged_out

    @property
    def lists(self):
        val = self.sshd.get("lists", {})
        return val if isinstance(val, dict) else {}

    @property
    def endpoints(self):
        val = self.sshd.get("endpoints", {})
        return val if isinstance(val, dict) else {}

    @property
    def prefer(self):
        val = self.sshd.get("prefer", ["ipv6", "ipv4"])
        return val if isinstance(val, (list, str)) else ["ipv6", "ipv4"]

    @property
    def allow_in(self):
        val = self.sshd.get("allow-in", {})
        return val if isinstance(val, dict) else {}

    @property
    def allow_out(self):
        val = self.sshd.get("allow-out", {})
        return val if isinstance(val, dict) else {}
