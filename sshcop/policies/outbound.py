# -*- coding: utf-8 -*-
## @file policies/outbound.py
#  @brief Outbound ProxyCommand bridge, jump bastion chaining, and host key verifier.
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

CYPHER_ALIASES = {
    "ed25519": "ssh-ed25519",
    "rsa": "ssh-rsa",
    "ecdsa": "ecdsa-sha2-nistp256",
}

SAFE_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")

def _resolve_bin(name):
    return shutil.which(name) or shutil.which(name, path=os.defpath) or name


class OutboundProxy:
    def __init__(self, config, matcher, resolver, logger=None):
        self.rules = config.allow_out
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

    def is_hostname_listed(self, target_host):
        if self.resolver.get_endpoint_config(target_host):
            return True
        try:
            ipaddress.ip_address(target_host)
            return True
        except ValueError:
            target_clean = target_host.rstrip(".").lower().strip()
            for h in (self.rules.get("hosts") or []):
                if not isinstance(h, str):
                    continue
                h_clean = h.rstrip(".").lower().strip()
                if h_clean.startswith(".") and (
                    target_clean.endswith(h_clean) or target_clean == h_clean.lstrip(".")
                ):
                    return True
                if target_clean == h_clean:
                    return True
        return False

    def is_ip_authorized(self, target_host, ip_obj):
        if not self.resolver.check_geoip(ip_obj, self.rules.get("geoip")):
            return False
        if self.is_hostname_listed(target_host):
            return True
        return self.matcher.matches_any(ip_obj, self.rules.get("ranges"))

    def _validate_jump_host(self, jump_host):
        if not jump_host:
            return None
        jh = self.validate_hostname_syntax(jump_host)
        if "*" in jh or jh.startswith("."):
            raise PermissionError(
                _("Invalid jump host '{host}': only exact hostnames or IPs are allowed.").format(host=jh)
            )
        # Ensure jump bastion itself resolves and is authorized by outbound policy
        jump_ips = self.resolver.resolve_and_sort(jh)
        if not jump_ips or not any(self.is_ip_authorized(jh, ip) for ip in jump_ips):
            raise PermissionError(
                _("Jump host '{host}' is unreachable or blocked by outbound policy.").format(host=jh)
            )
        return jh

    def verify_remote_key(self, ip_str, port, extra_fps=None, extra_cyphers=None, jump_host=None):
        allowed_cyphers = extra_cyphers if extra_cyphers is not None else self.rules.get("cyphers")
        allowed_fps = extra_fps if extra_fps is not None else self.rules.get("fingerprints")

        if not allowed_cyphers and not allowed_fps:
            return True

        norm_cyphers = [CYPHER_ALIASES.get(str(c).lower(), str(c).lower()) for c in (allowed_cyphers or [])]
        try:
            ssh_bin = _resolve_bin("ssh")
            keyscan_bin = _resolve_bin("ssh-keyscan")
            keygen_bin = _resolve_bin("ssh-keygen")

            if jump_host:
                # Use ProxyCommand=none to avoid recursive sshcop ProxyCommand loops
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
            for line in keygen.stdout.splitlines():
                parts = line.split()
                if len(parts) < 2:
                    continue
                fp = parts[1]
                key_type = parts[-1].strip("()").lower()
                mapped_type = CYPHER_ALIASES.get(key_type, key_type)

                cypher_ok = (not norm_cyphers) or (mapped_type in norm_cyphers)
                fp_ok = (not allowed_fps) or (fp in allowed_fps)
                if cypher_ok and fp_ok:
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
        jump_host = self._validate_jump_host(ep_cfg.get("jump"))
        candidates = self.resolver.resolve_and_sort(target_host)

        if not candidates:
            raise PermissionError(_("No valid IP resolved for {host}").format(host=target_host))

        authorized_ips = [ip_obj for ip_obj in candidates if self.is_ip_authorized(target_host, ip_obj)]
        if not authorized_ips:
            raise PermissionError(
                _("Destination {host} is not authorized by outbound or GeoIP policy").format(host=target_host)
            )

        ep_fps = ep_cfg.get("fingerprints")
        ep_cyphers = ep_cfg.get("cyphers")

        if jump_host:
            selected_ip = authorized_ips[0]
            if not self.verify_remote_key(
                str(selected_ip), port, extra_fps=ep_fps, extra_cyphers=ep_cyphers, jump_host=jump_host
            ):
                raise PermissionError(
                    _("Invalid cipher or host fingerprint on {host} ({ip}) via jump {jump}").format(
                        host=target_host, ip=selected_ip, jump=jump_host
                    )
                )
            self.audit.info(f"OUTBOUND ALLOWED (JUMP): {target_host} -> [{selected_ip}]:{port} via {jump_host}")
            ssh_bin = _resolve_bin("ssh")
            # Prevent recursive ProxyCommand loop when connecting to jump_host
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

        if not self.verify_remote_key(str(selected_ip), port, extra_fps=ep_fps, extra_cyphers=ep_cyphers):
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
