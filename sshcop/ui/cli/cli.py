##
# @file sshcop/ui/cli/cli.py
# @brief Command-line interface and dispatcher for sshcop.
#
# SPDX-FileCopyrightText: 2026 Christian Tosta
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import argparse
import os
from collections.abc import Sequence
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from sshcop import _, __version__
from sshcop.commands import ConfigAuditor, ConfigChecker, ConfigDumper, HostExplainer
from sshcop.config import ConfigLoader, ConfigParser, ConfigValidationError
from sshcop.entities import IpTokenMatcher
from sshcop.policies import InboundPolicy, OutboundProxy
from sshcop.resolvers import (
    DnsResolver,
    GeoIPResolver,
    InterfaceResolver,
    PreferProfileResolver,
)


def discover_config_paths(
    config_paths: Sequence[str | os.PathLike[str]] | None = None,
    load_user_config: bool = True,
) -> list[str]:
    paths: list[str] = []

    if config_paths:
        for raw_path in config_paths:
            path_str = str(raw_path).strip()
            if path_str:
                paths.append(path_str)
    else:
        sys_cfg = (
            Path(os.environ.get("SSHCOP_SYSCONFDIR", "/etc/sshcop")) / "config.yaml"
        )
        if sys_cfg.is_file():
            paths.append(str(sys_cfg))

    if load_user_config:
        xdg_cfg = os.environ.get("XDG_CONFIG_HOME")
        user_base = Path(xdg_cfg) if xdg_cfg else (Path.home() / ".config")
        user_cfg = user_base / "sshcop" / "config.yaml"
        if user_cfg.is_file() and str(user_cfg) not in paths:
            paths.append(str(user_cfg))

    return paths


DEFAULT_CONFIG_PATHS: list[str] = discover_config_paths()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sshcop",
        description=_("Bidirectional SSH access and routing policy engine."),
    )
    parser.add_argument(
        "-V", "--version", action="version", version=f"%(prog)s {__version__}"
    )
    parser.add_argument(
        "-c",
        "--config",
        action="append",
        default=[],
        help=_("Configuration YAML file path"),
    )
    parser.add_argument(
        "-q", "--quiet", action="store_true", help=_("Suppress non-error output")
    )
    parser.add_argument(
        "--fcrdns",
        action="store_true",
        help=_("Enable explicit FCrDNS verification for hostname rules"),
    )
    parser.add_argument(
        "-t", "--check", action="store_true", help=_("Validate configuration and exit")
    )

    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        "-d",
        "--dump",
        action="store_true",
        help=_("Dump normalized effective configuration as YAML"),
    )
    mode_group.add_argument(
        "-a",
        "--audit",
        action="store_true",
        help=_("Audit configuration files, permissions, policies, and environment"),
    )
    mode_group.add_argument(
        "-e",
        "--explain",
        metavar="TARGET",
        help=_("Explain route/prefer resolution for TARGET"),
    )
    mode_group.add_argument(
        "-o",
        "--proxy",
        nargs=2,
        metavar=("HOST", "PORT"),
        help=_("Connect and bridge stdio to HOST on PORT"),
    )
    mode_group.add_argument(
        "-i",
        "--inbound",
        nargs="+",
        metavar="ARG",
        help=_("Evaluate inbound connection (RHOST [RUSER])"),
    )
    return parser


def _resolve_config_layers(
    cli_paths: Sequence[str | os.PathLike[str]] | None,
) -> list[str]:
    if cli_paths:
        return [str(p).strip() for p in cli_paths if str(p).strip()]
    env_cfg = os.environ.get("SSHCOP_CONFIG", "").strip()
    if env_cfg:
        return [env_cfg]
    return [p for p in DEFAULT_CONFIG_PATHS if os.path.exists(p)]


def _load_parsed_config(
    layer_paths: Sequence[str | os.PathLike[str]],
    validate: bool = True,
) -> dict[str, Any]:
    loader = ConfigLoader(require_jsonschema=validate)
    parser = ConfigParser()
    merged = loader.load_and_merge(layer_paths, validate=validate)
    return parser.parse(merged, prune=False)


def _split_host_port(spec: str) -> tuple[str, str]:
    if spec.startswith("[") and "]:" in spec:
        host_part, port_part = spec[1:].split("]:", 1)
        return host_part, port_part
    if ":" in spec and spec.count(":") == 1:
        host_part, port_part = spec.split(":", 1)
        return host_part, port_part
    return spec, "22"


class CommandLineInterface:
    """Top-level CLI orchestrator for sshcop."""

    def __init__(self, parser: argparse.ArgumentParser | None = None) -> None:
        self.parser: argparse.ArgumentParser = parser or build_parser()

    @staticmethod
    def _build_runtime_context(
        parsed: dict[str, Any],
    ) -> tuple[
        SimpleNamespace,
        IpTokenMatcher,
        DnsResolver,
        GeoIPResolver,
        InterfaceResolver,
    ]:
        sshd_cfg = (parsed or {}).get("sshd") or {}
        ns_cfg = SimpleNamespace(
            geoip_db=sshd_cfg.get("geoip_db"),
            networks=sshd_cfg.get("networks") or {},
            endpoints=sshd_cfg.get("endpoints") or {},
            inbound=sshd_cfg.get("inbound") or {},
            outbound=sshd_cfg.get("outbound") or {},
        )
        matcher = IpTokenMatcher(custom_networks=ns_cfg.networks)
        iface_resolver = InterfaceResolver()
        prefer_resolver = PreferProfileResolver(
            profiles=sshd_cfg.get("prefer"),
            interface_resolver=iface_resolver,
        )
        dns_resolver = DnsResolver(
            matcher=matcher,
            prefer_resolver=prefer_resolver,
            endpoints=ns_cfg.endpoints,
        )
        geoip_resolver = GeoIPResolver(db_path=ns_cfg.geoip_db)
        return ns_cfg, matcher, dns_resolver, geoip_resolver, iface_resolver

    def _run_proxy(
        self,
        args: argparse.Namespace,
        parsed: dict[str, Any],
    ) -> int:
        ns_cfg, matcher, dns_resolver, geoip_resolver, iface_resolver = (
            self._build_runtime_context(parsed)
        )
        host, port = args.proxy
        proxy = OutboundProxy(
            config=ns_cfg,
            matcher=matcher,
            resolver=dns_resolver,
            geoip_resolver=geoip_resolver,
            interface_resolver=iface_resolver,
            require_fcrdns=args.fcrdns,
        )
        try:
            proxy.connect_and_bridge(host, port)
            return 0
        except PermissionError as exc:
            if not args.quiet:
                print(str(exc))
            return 1

    def _run_inbound(
        self,
        args: argparse.Namespace,
        parsed: dict[str, Any],
    ) -> int:
        ns_cfg, matcher, dns_resolver, geoip_resolver, iface_resolver = (
            self._build_runtime_context(parsed)
        )
        rhost = args.inbound[0]
        ruser = (
            args.inbound[1] if len(args.inbound) > 1 else os.environ.get("PAM_USER")
        )
        inbound = InboundPolicy(
            config=ns_cfg,
            matcher=matcher,
            resolver=dns_resolver,
            geoip_resolver=geoip_resolver,
            interface_resolver=iface_resolver,
            require_fcrdns=args.fcrdns,
        )
        allowed = inbound.evaluate(rhost, ruser=ruser, quiet=args.quiet)
        return 0 if allowed else 1

    def dispatch(self, args: argparse.Namespace) -> int:
        layers = _resolve_config_layers(args.config)

        if args.check:
            check_rc = ConfigChecker().run(layers, quiet=args.quiet)
            if check_rc != 0:
                return check_rc
            if not args.dump:
                return check_rc

        if args.dump:
            return ConfigDumper().run(layers, prune=True, quiet=args.quiet)

        if args.audit:
            return ConfigAuditor().run(layers, quiet=args.quiet)

        try:
            parsed = _load_parsed_config(layers, validate=False)
        except (ConfigValidationError, ValueError, OSError) as exc:
            if not args.quiet:
                print(_("CONFIG ERROR: {err}").format(err=exc))
            return 1

        if args.explain:
            return HostExplainer(parsed).run(args.explain, quiet=args.quiet)

        if args.proxy:
            return self._run_proxy(args, parsed)

        if args.inbound:
            return self._run_inbound(args, parsed)

        self.parser.print_help()
        return 0

    def main(self, argv: Sequence[str] | None = None) -> int:
        parsed_args = self.parser.parse_args(argv)
        return self.dispatch(parsed_args)
