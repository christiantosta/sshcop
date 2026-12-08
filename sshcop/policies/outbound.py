##
# @file sshcop/policies/outbound.py
# @brief Outbound SSH policy enforcement, host key verification, and stdio bridge for sshcop.
#
# SPDX-FileCopyrightText: 2026 Christian Tosta
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import ipaddress
import os
import re
import select
import shutil
import socket
import subprocess
import sys
from collections.abc import Iterable
from typing import Any

from sshcop import _
from sshcop.entities import EndpointEntity
from sshcop.policies.base import BasePolicy

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

SAFE_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")
KEY_TYPE_NORMALIZE: dict[str, str] = {
    "ssh-ed25519": "ed25519",
    "ed25519": "ed25519",
    "ecdsa-sha2-nistp256": "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384": "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521": "ecdsa-sha2-nistp521",
    "rsa-sha2-256": "rsa-sha2-256",
    "rsa-sha2-512": "rsa-sha2-512",
    "ssh-rsa": "ssh-rsa",
}


class OutboundProxy(BasePolicy):
    """Enforces outbound SSH rules, verifies host keys, and bridges stdio to the target."""

    def __init__(
        self,
        config: Any,
        matcher: Any,
        resolver: Any = None,
        geoip_resolver: Any = None,
        interface_resolver: Any = None,
        logger: Any = None,
        require_fcrdns: bool = False,
    ) -> None:
        super().__init__(
            config=config,
            matcher=matcher,
            resolver=resolver,
            geoip_resolver=geoip_resolver,
            interface_resolver=interface_resolver,
            logger=logger,
            require_fcrdns=require_fcrdns,
        )
        outbound_cfg = getattr(config, "outbound", {}) or {}
        self.deny_cfg: dict[str, Any] = outbound_cfg.get("deny") or {}
        self.allow_cfg: dict[str, Any] = outbound_cfg.get("allow") or {}

        self.endpoints: dict[str, EndpointEntity] = {}
        for key, ep in (getattr(config, "endpoints", {}) or {}).items():
            if isinstance(ep, EndpointEntity):
                self.endpoints[ep.name] = ep
            elif isinstance(key, str) and isinstance(ep, dict):
                ent = EndpointEntity(
                    name=key,
                    addresses=ep.get("addresses"),
                    jump_host=ep.get("jump_host") or ep.get("jump"),
                    fingerprints=ep.get("fingerprints"),
                )
                self.endpoints[ent.name] = ent

    @staticmethod
    def validate_hostname_syntax(host: str) -> str:
        if not isinstance(host, str):
            raise PermissionError(_("Invalid hostname type"))
        clean = host.strip()
        if (
            not clean
            or clean.startswith(("-", "*", "."))
            or not SAFE_HOST_RE.match(clean)
        ):
            raise PermissionError(
                _("Unsafe or invalid target hostname '{host}'").format(host=host)
            )
        return clean

    def _validate_jump_host(self, jump_host: str | None) -> str | None:
        if not jump_host:
            return None
        clean_jump = self.validate_hostname_syntax(jump_host)
        jump_candidates = self.resolver.resolve_and_sort(clean_jump)
        if not jump_candidates:
            raise PermissionError(
                _("No resolvable address for jump host '{jump}'").format(
                    jump=clean_jump
                )
            )
        authorized_jump = [
            ip_obj
            for ip_obj in jump_candidates
            if self.is_ip_authorized(clean_jump, ip_obj)
        ]
        if not authorized_jump:
            raise PermissionError(
                _("Jump host '{jump}' is not authorized by outbound policy").format(
                    jump=clean_jump
                )
            )
        return clean_jump

    def _get_endpoint(self, hostname: str | None) -> EndpointEntity | None:
        if not hostname or not isinstance(hostname, str):
            return None
        return self.endpoints.get(hostname.strip().rstrip(".").lower())

    @staticmethod
    def _fingerprint_matches(
        key_type: str,
        sha256_tok: str,
        patterns: Iterable[str],
    ) -> bool:
        typed_candidate = f"{key_type}:{sha256_tok}"
        for raw_pat in patterns:
            pat = str(raw_pat).strip()
            if not pat:
                continue
            if pat == typed_candidate or pat == sha256_tok:
                return True
        return False

    def _matches_outbound_deny(
        self,
        hostname: str,
        ip_obj: IPAddress,
        iface_name: str | None,
        fingerprint: str | None,
    ) -> bool:
        if self.matches_interface(iface_name, self.deny_cfg.get("interfaces")):
            return True
        if self.matches_named_networks(ip_obj, self.deny_cfg.get("networks")):
            return True
        if self.matches_ranges(
            ip_obj, self.deny_cfg.get("ranges"), allow_rfc_tokens=True
        ):
            return True
        if self.matches_host(ip_obj, self.deny_cfg.get("hosts"), hostname=hostname):
            return True
        if self.matches_geoip_any(ip_obj, self.deny_cfg.get("geoip")):
            return True
        deny_fps: list[str] = self.deny_cfg.get("fingerprints") or []
        return bool(fingerprint and fingerprint in deny_fps)

    def is_ip_authorized(
        self,
        hostname: str,
        ip_obj: IPAddress,
        fingerprint: str | None = None,
    ) -> bool:
        ep = self._get_endpoint(hostname)
        iface_name = self.interface_resolver.get_egress_interface(ip_obj)
        if self._matches_outbound_deny(hostname, ip_obj, iface_name, fingerprint):
            return False

        allow_ifaces: list[str] = self.allow_cfg.get("interfaces") or []
        allow_geo: list[str] = self.allow_cfg.get("geoip") or []
        allow_nets: list[str] = self.allow_cfg.get("networks") or []
        allow_ranges: list[str] = self.allow_cfg.get("ranges") or []
        allow_hosts: list[str] = self.allow_cfg.get("hosts") or []
        allow_fps: list[str] = self.allow_cfg.get("fingerprints") or []

        if allow_ifaces and not self.matches_interface(iface_name, allow_ifaces):
            return False
        if not self.allows_geoip(ip_obj, allow_geo):
            return False
        if fingerprint and allow_fps and fingerprint not in allow_fps:
            return False

        has_selectors = bool(allow_nets or allow_ranges or allow_hosts or allow_fps)
        if ep is not None and not has_selectors:
            return True
        if not has_selectors:
            return bool(allow_ifaces or allow_geo)

        if self.matches_named_networks(ip_obj, allow_nets):
            return True
        if self.matches_ranges(ip_obj, allow_ranges, allow_rfc_tokens=False):
            return True
        if self.matches_host(ip_obj, allow_hosts, hostname=hostname):
            return True
        return bool(fingerprint and fingerprint in allow_fps)

    @staticmethod
    def _build_scan_cmd(
        ip_str: str,
        port_num: int,
        jump_host: str | None,
    ) -> list[str] | None:
        if jump_host:
            ssh_bin = shutil.which("ssh") or shutil.which("ssh", path=os.defpath)
            if not ssh_bin:
                return None
            return [
                ssh_bin,
                "-o",
                "BatchMode=yes",
                "-o",
                "ProxyCommand=none",
                "-o",
                "ConnectTimeout=5",
                "-W",
                f"{ip_str}:{port_num}",
                "--",
                jump_host,
            ]

        keyscan_bin = shutil.which("ssh-keyscan") or shutil.which(
            "ssh-keyscan", path=os.defpath
        )
        if not keyscan_bin:
            return None
        return [
            keyscan_bin,
            "-T",
            "3",
            "-p",
            str(port_num),
            "--",
            ip_str,
        ]

    def _extract_sha256_token(self, keygen_bin: str, pub_line: str) -> str | None:
        try:
            fp_proc = subprocess.run(
                [keygen_bin, "-lf", "-"],
                input=pub_line + "\n",
                capture_output=True,
                text=True,
                timeout=3.0,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return None

        for out_line in fp_proc.stdout.splitlines():
            for tok in out_line.split():
                if tok.startswith("SHA256:"):
                    return tok
        return None

    def verify_remote_key(
        self,
        ip_str: str,
        port: int,
        extra_fps: Iterable[str] | None = None,
        jump_host: str | None = None,
    ) -> bool:
        try:
            port_num = int(port)
            if not (1 <= port_num <= 65535):
                return False
        except (TypeError, ValueError):
            return False

        clean_ip = str(ip_str).strip()
        if not clean_ip or clean_ip.startswith("-"):
            return False

        allowed_fps: list[str] = [
            str(fp).strip() for fp in (self.allow_cfg.get("fingerprints") or []) if fp
        ]
        if extra_fps:
            allowed_fps.extend([str(fp).strip() for fp in extra_fps if fp])
        denied_fps: list[str] = [
            str(fp).strip() for fp in (self.deny_cfg.get("fingerprints") or []) if fp
        ]
        if not allowed_fps and not denied_fps:
            return True

        cmd = self._build_scan_cmd(clean_ip, port_num, jump_host)
        keygen_bin = shutil.which("ssh-keygen") or shutil.which(
            "ssh-keygen", path=os.defpath
        )
        if not cmd or not keygen_bin:
            return False

        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=5.0,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return False
        if proc.returncode != 0 or not proc.stdout:
            return False

        matched_allow = not allowed_fps
        saw_valid_key = False
        for line in proc.stdout.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            parts = stripped.split()
            if len(parts) < 3:
                continue
            key_type = KEY_TYPE_NORMALIZE.get(parts[1], parts[1])
            tok = self._extract_sha256_token(keygen_bin, " ".join(parts[1:]))
            if not tok:
                continue
            saw_valid_key = True
            if denied_fps and self._fingerprint_matches(key_type, tok, denied_fps):
                return False
            if allowed_fps and self._fingerprint_matches(key_type, tok, allowed_fps):
                matched_allow = True
        return saw_valid_key and matched_allow

    @staticmethod
    def _pump_stdio(sock: socket.socket) -> None:
        """Bidirectional non-blocking stdio <-> socket bridge safe against partial/blocked writes."""
        stdin_fd = sys.stdin.buffer.fileno()
        stdout_fd = sys.stdout.buffer.fileno()
        sock_fd = sock.fileno()

        os.set_blocking(stdin_fd, False)
        os.set_blocking(stdout_fd, False)
        sock.setblocking(False)

        to_sock = bytearray()
        to_stdout = bytearray()
        eof_stdin = False
        eof_sock = False

        while True:
            if eof_stdin and eof_sock and not to_sock and not to_stdout:
                break

            rlist: list[int] = []
            wlist: list[int] = []

            if not eof_stdin and len(to_sock) < 262144:
                rlist.append(stdin_fd)
            if not eof_sock and len(to_stdout) < 262144:
                rlist.append(sock_fd)
            if to_sock:
                wlist.append(sock_fd)
            if to_stdout:
                wlist.append(stdout_fd)

            try:
                readable, writable, _ = select.select(rlist, wlist, [], 1.0)
            except OSError:
                break

            if stdin_fd in readable:
                try:
                    chunk = os.read(stdin_fd, 65536)
                    if not chunk:
                        eof_stdin = True
                    else:
                        to_sock.extend(chunk)
                except BlockingIOError:
                    pass
                except OSError:
                    eof_stdin = True

            if sock_fd in readable:
                try:
                    chunk = sock.recv(65536)
                    if not chunk:
                        eof_sock = True
                    else:
                        to_stdout.extend(chunk)
                except BlockingIOError:
                    pass
                except OSError:
                    eof_sock = True

            if sock_fd in writable and to_sock:
                try:
                    sent = sock.send(bytes(to_sock))
                    if sent > 0:
                        del to_sock[:sent]
                except BlockingIOError:
                    pass
                except OSError:
                    break

            if stdout_fd in writable and to_stdout:
                try:
                    written = os.write(stdout_fd, bytes(to_stdout))
                    if written > 0:
                        del to_stdout[:written]
                except BlockingIOError:
                    pass
                except OSError:
                    break

    def _exec_via_jump(
        self,
        clean_host: str,
        jump_host: str,
        first_ip: str,
        port_num: int,
        extra_fps: list[str],
    ) -> None:
        if not self.verify_remote_key(
            first_ip, port_num, extra_fps=extra_fps, jump_host=jump_host
        ):
            raise PermissionError(
                _("Host key verification failed for '{host}' via '{jump}'").format(
                    host=clean_host, jump=jump_host
                )
            )
        ssh_bin = shutil.which("ssh") or shutil.which("ssh", path=os.defpath)
        if not ssh_bin:
            raise PermissionError(
                _("ssh binary not found for jump host '{jump}'").format(jump=jump_host)
            )
        os.execvp(
            ssh_bin,
            [
                ssh_bin,
                "-o",
                "ProxyCommand=none",
                "-W",
                f"{first_ip}:{port_num}",
                "--",
                jump_host,
            ],
        )

    def _connect_direct(
        self,
        clean_host: str,
        authorized: list[IPAddress],
        port_num: int,
        extra_fps: list[str],
    ) -> None:
        for ip_obj in authorized:
            ip_str = str(ip_obj)
            sock: socket.socket | None = None
            try:
                sock = socket.create_connection((ip_str, port_num), timeout=5.0)
                if not self.verify_remote_key(ip_str, port_num, extra_fps=extra_fps):
                    sock.close()
                    continue
                self._pump_stdio(sock)
                return
            except OSError:
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass
                continue

        raise PermissionError(
            _("Unable to connect or verify host key for '{host}'").format(
                host=clean_host
            )
        )

    def connect_and_bridge(self, host: str, port: int) -> None:
        clean_host = self.validate_hostname_syntax(host)
        try:
            port_num = int(port)
            if not (1 <= port_num <= 65535):
                raise ValueError
        except ValueError as exc:
            raise PermissionError(
                _("Invalid target port '{port}'").format(port=port)
            ) from exc

        ep = self._get_endpoint(clean_host)
        jump_host = self._validate_jump_host(ep.jump_host if ep else None)
        extra_fps = list(ep.fingerprints) if ep else []

        candidates = self.resolver.resolve_and_sort(clean_host)
        if not candidates:
            raise PermissionError(
                _("No resolvable address for '{host}'").format(host=clean_host)
            )

        authorized = [
            ip_obj for ip_obj in candidates if self.is_ip_authorized(clean_host, ip_obj)
        ]
        if not authorized:
            raise PermissionError(
                _("No authorized IP for outbound target '{host}'").format(
                    host=clean_host
                )
            )

        if jump_host:
            self._exec_via_jump(
                clean_host, jump_host, str(authorized[0]), port_num, extra_fps
            )
            return
        self._connect_direct(clean_host, authorized, port_num, extra_fps)

    def evaluate(self, host: str, port: int = 22) -> None:
        self.connect_and_bridge(host, port)
