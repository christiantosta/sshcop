# -*- coding: utf-8 -*-
## @file policies/outbound.py
#  @brief Outbound ProxyCommand bridge, jump bastion chaining, and algorithm-bound host key verifier (v2).
#
#  SPDX-FileCopyrightText: 2026 Christian Tosta
#  SPDX-License-Identifier: GPL-3.0-only

import os
import re
import shutil
import sys
import socket
import select
import ipaddress
import subprocess
from sshcop import _
from sshcop.audit import AuditLogger
from sshcop.networks import match_hostname

KEY_TYPE_NORMALIZE = {
    "ed25519": "ed25519",
    "ssh-ed25519": "ed25519",
    "rsa": "rsa-sha2-512",
    "ssh-rsa": "ssh-rsa",
    "rsa-sha2-256": "rsa-sha2-256",
    "rsa-sha2-512": "rsa-sha2-512",
    "ecdsa": "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp256": "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384": "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521": "ecdsa-sha2-nistp521",
}

SAFE_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")


def _resolve_bin(name):
    return shutil.which(name) or shutil.which(name, path=os.defpath) or name


def _normalize_bound_fingerprint(entry):
    """Parse '<algo>:SHA256:<hash>' (or legacy 'SHA256:<hash>') into (algo_or_none, fp)."""
    raw = str(entry).strip()
    if not raw:
        return None, ""
    if raw.startswith("SHA256:"):
        return None, raw
    if ":SHA256:" in raw:
        algo, rest = raw.split(":SHA256:", 1)
        norm_algo = KEY_TYPE_NORMALIZE.get(algo.lower().strip(), algo.lower().strip())
        return norm_algo, f"SHA256:{rest}"
    return None, raw


class OutboundProxy:
    def __init__(self, config, matcher, resolver, logger=None):
        self.deny_rules = config.outbound.get("deny") or {}
        self.allow_rules = config.outbound.get("allow") or {}
        self.matcher = matcher
        self.resolver = resolver
        self.audit = logger or AuditLogger()

    @staticmethod
    def validate_hostname_syntax(host):
        if not isinstance(host, str):
            raise PermissionError(_("Invalid hostname."))
        h = host.strip()
        if not h or h.startswith("-") or not SAFE_HOST_RE.match(h):
            raise PermissionError(_("Unsafe or invalid hostname '{host}'.").format(host=host))
        return h

    def _matches_deny(self, target_host, ip_obj):
        # 1. Hostname / wildcard glob check (cheapest)
        if match_hostname(target_host, self.deny_rules.get("hosts")):
            return True
        # 2. Named networks & explicit CIDR ranges
        if self.matcher.matches_network_names(ip_obj, self.deny_rules.get("networks")):
            return True
        if self.matcher.matches_any(ip_obj, self.deny_rules.get("ranges"), allow_rfc_tokens=True):
            return True
        # 3. Lazy egress interface check
        deny_ifaces = self.deny_rules.get("interfaces")
        if deny_ifaces:
            egress = self.matcher.iface_resolver.get_egress_interface(ip_obj)
            if egress and egress in deny_ifaces:
                return True
        # 4. GeoIP country block check
        if self.resolver.matches_geoip_any(ip_obj, self.deny_rules.get("geoip")):
            return True
        return False

    def _matches_allow(self, target_host, ip_obj):
        allowed_hosts = self.allow_rules.get("hosts") or []
        allowed_nets = self.allow_rules.get("networks") or []
        allowed_ranges = self.allow_rules.get("ranges") or []
        allowed_ifaces = self.allow_rules.get("interfaces") or []
        allowed_geoip = self.allow_rules.get("geoip") or []

        has_any_rule = bool(
            allowed_hosts or allowed_nets or allowed_ranges or allowed_ifaces or allowed_geoip
        )
        if not has_any_rule:
            return False

        # 1. Explicit hostname/glob match
        if match_hostname(target_host, allowed_hosts):
            return True

        # 2. Static endpoint defined in config: allow directly only when no network/interface/geoip
        #    restrictions exist; otherwise, validate its resolved IP against those rules as well.
        ep_cfg = self.resolver.get_endpoint_config(target_host)
        has_net_rules = bool(allowed_nets or allowed_ranges or allowed_ifaces or allowed_geoip)
        if ep_cfg and not has_net_rules:
            return True

        # 3. Validate resolved IP (including IP literals) against allow networks/ranges/interfaces/geoip
        if allowed_nets and self.matcher.matches_network_names(ip_obj, allowed_nets):
            return True
        if allowed_ranges and self.matcher.matches_any(ip_obj, allowed_ranges, allow_rfc_tokens=False):
            return True
        if allowed_ifaces:
            egress = self.matcher.iface_resolver.get_egress_interface(ip_obj)
            if egress and egress in allowed_ifaces:
                return True
        if allowed_geoip and self.resolver.matches_geoip_any(ip_obj, allowed_geoip):
            return True

        return False


    def is_ip_authorized(self, target_host, ip_obj):
        if self._matches_deny(target_host, ip_obj):
            return False
        return self._matches_allow(target_host, ip_obj)

    def _validate_jump_host(self, jump_host):
        if not jump_host:
            return None
        jh = self.validate_hostname_syntax(jump_host)
        if "*" in jh or jh.startswith("."):
            raise PermissionError(
                _("Invalid jump host '{host}': only exact hostnames or IPs are allowed.").format(host=jh)
            )
        jump_ips = self.resolver.resolve_and_sort(jh)
        if not jump_ips or not any(self.is_ip_authorized(jh, ip) for ip in jump_ips):
            raise PermissionError(
                _("Jump host '{host}' is unreachable or blocked by outbound policy.").format(host=jh)
            )
        return jh

    def verify_remote_key(self, ip_str, port, extra_fps=None, jump_host=None):
        deny_fps = [_normalize_bound_fingerprint(x) for x in (self.deny_rules.get("fingerprints") or [])]
        allow_fps_raw = extra_fps if extra_fps is not None else self.allow_rules.get("fingerprints")
        allow_fps = [_normalize_bound_fingerprint(x) for x in (allow_fps_raw or [])]

        if not deny_fps and not allow_fps:
            return True

        try:
            ssh_bin = _resolve_bin("ssh")
            keyscan_bin = _resolve_bin("ssh-keyscan")
            keygen_bin = _resolve_bin("ssh-keygen")

            if jump_host:
                cmd = [
                    ssh_bin, "-o", "BatchMode=yes", "-o", "ProxyCommand=none", "--", jump_host,
                    "ssh-keyscan", "-T", "2", "-p", str(port), "--", ip_str,
                ]
            else:
                cmd = [keyscan_bin, "-T", "2", "-p", str(port), "--", ip_str]

            scan = subprocess.run(cmd, capture_output=True, text=True, check=True, timeout=8)  # nosec B603
            lines = [line for line in scan.stdout.splitlines() if line and not line.startswith("#")]
            if not lines:
                return False

            keygen = subprocess.run(  # nosec B603
                [keygen_bin, "-lf", "-"],
                input="\n".join(lines), capture_output=True, text=True, check=True, timeout=5
            )

            scanned_keys = []
            for line in keygen.stdout.splitlines():
                parts = line.split()
                if len(parts) < 2:
                    continue
                fp = parts[1]
                key_type = parts[-1].strip("()").lower()
                norm_algo = KEY_TYPE_NORMALIZE.get(key_type, key_type)
                scanned_keys.append((norm_algo, fp))

            if not scanned_keys:
                return False

            # Reject immediately if any presented host key matches outbound.deny.fingerprints
            for norm_algo, fp in scanned_keys:
                for d_algo, d_fp in deny_fps:
                    if fp == d_fp and (d_algo is None or d_algo == norm_algo):
                        return False

            if not allow_fps:
                return True

            for norm_algo, fp in scanned_keys:
                for a_algo, a_fp in allow_fps:
                    if fp == a_fp and (a_algo is None or a_algo == norm_algo):
                        return True
            return False
        except Exception as e:
            self.audit.error(f"Error verifying remote host key for {ip_str}: {e}")
            return False

    def connect_and_bridge(self, target_host, target_port):
        target_host = self.validate_hostname_syntax(target_host)
        try:
            port = int(target_port)
            if not (1 <= port <= 65535):
                raise ValueError
        except ValueError:
            raise PermissionError(_("Invalid destination port: {port}").format(port=target_port))

        ep_cfg = self.resolver.get_endpoint_config(target_host)
        raw_jump = ep_cfg.get("jump_host") or ep_cfg.get("jump")
        jump_host = self._validate_jump_host(raw_jump)
        candidates = self.resolver.resolve_and_sort(target_host)

        if not candidates:
            raise PermissionError(_("No valid IP resolved for {host}").format(host=target_host))

        authorized_ips = [ip_obj for ip_obj in candidates if self.is_ip_authorized(target_host, ip_obj)]
        if not authorized_ips:
            raise PermissionError(
                _("Destination {host} is not authorized by outbound or GeoIP policy").format(host=target_host)
            )

        ep_fps = ep_cfg.get("fingerprints")

        if jump_host:
            selected_ip = authorized_ips[0]
            if not self.verify_remote_key(str(selected_ip), port, extra_fps=ep_fps, jump_host=jump_host):
                raise PermissionError(
                    _("Invalid cipher or host fingerprint on {host} ({ip}) via jump {jump}").format(
                        host=target_host, ip=selected_ip, jump=jump_host
                    )
                )
            self.audit.info(f"OUTBOUND ALLOWED (JUMP): {target_host} -> [{selected_ip}]:{port} via {jump_host}")
            ssh_bin = _resolve_bin("ssh")
            os.execvp(ssh_bin, [ssh_bin, "-o", "ProxyCommand=none", "-W", f"[{selected_ip}]:{port}", "--", jump_host])  # nosec B606

        selected_sock = None
        selected_ip = None

        for ip_obj in authorized_ips:
            try:
                selected_sock = socket.create_connection((str(ip_obj), port), timeout=1.0)
                selected_ip = ip_obj
                break
            except (socket.timeout, OSError):
                continue

        if not selected_sock:
            raise PermissionError(
                _("No reachable IP for {host}:{port}").format(host=target_host, port=port)
            )

        if not self.verify_remote_key(str(selected_ip), port, extra_fps=ep_fps):
            selected_sock.close()
            raise PermissionError(
                _("Invalid cipher or host fingerprint on {host} ({ip})").format(host=target_host, ip=selected_ip)
            )

        self.audit.info(f"OUTBOUND ALLOWED: {target_host} -> [{selected_ip}]:{port}")
        self._pump_stdio(selected_sock)

    @staticmethod
    def _pump_stdio(sock):
        sock.setblocking(False)
        stdin_fd = sys.stdin.buffer.fileno()
        stdout_fd = sys.stdout.buffer.fileno()

        try:
            while True:
                rlist, _, _ = select.select([stdin_fd, sock], [], [])
                if stdin_fd in rlist:
                    data = os.read(stdin_fd, 8192)
                    if not data:
                        break
                    sock.sendall(data)
                if sock in rlist:
                    data = sock.recv(8192)
                    if not data:
                        break
                    os.write(stdout_fd, data)
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            sock.close()
