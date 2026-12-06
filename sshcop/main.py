# -*- coding: utf-8 -*-
## @file main.py
#  @brief CLI entry point for sshcop.
#
#  SPDX-FileCopyrightText: 2026 Christian Tosta
#  SPDX-License-Identifier: GPL-3.0-only

import os
import sys

from sshcop import _
from sshcop.audit import AuditLogger
from sshcop.cli import CommandLineInterface
from sshcop.config import Config
from sshcop.networks import NetworkMatcher
from sshcop.resolver import HostResolver
from sshcop.policies import InboundPolicy, OutboundProxy
from sshcop.commands import HostExplainer, ConfigChecker, HostMatcher


def main():
    audit = AuditLogger()
    cli = CommandLineInterface()
    args = cli.parse()

    is_inbound = args.inbound is not None
    try:
        cfg = Config(args.config, load_user_config=(not is_inbound))
    except Exception as e:
        audit.error(f"Error loading configuration {args.config}: {e}")
        sys.stderr.write(
            "[sshcop] " + _("Error loading configuration {path}: {err}").format(path=args.config, err=e) + "\n"
        )
        sys.exit(1)

    matcher = NetworkMatcher(cfg.networks)

    if args.check:
        checker = ConfigChecker(cfg, matcher)
        rc = checker.run()
        if rc != 0 or not args.dump:
            sys.exit(rc)

    if args.dump:
        print(cfg.dump_yaml(), end="")
        return 0

    resolver = HostResolver(matcher, prefer_rules=cfg.prefer, endpoints=cfg.endpoints)

    if is_inbound:
        rhost = os.environ.get("PAM_RHOST") or (args.inbound[0] if args.inbound else "")
        ruser = os.environ.get("PAM_USER") or (args.inbound[1] if len(args.inbound) > 1 else None)
        if not rhost:
            sys.stderr.write("[sshcop] " + _("Source IP address not provided") + "\n")
            sys.exit(1)
        policy = InboundPolicy(cfg, matcher, resolver, logger=audit)
        sys.exit(0 if policy.evaluate(rhost, ruser=ruser, quiet=args.quiet) else 1)

    elif args.outbound:
        proxy = OutboundProxy(cfg, matcher, resolver, logger=audit)
        try:
            proxy.connect_and_bridge(args.outbound[0], args.outbound[1])
        except PermissionError as e:
            audit.warning(f"OUTBOUND DENIED: {e}")
            sys.stderr.write("[sshcop] " + _("OUTBOUND DENIED: {reason}").format(reason=e) + "\n")
            sys.exit(1)

    elif args.match:
        if len(args.match) > 3:
            sys.stderr.write("[sshcop] " + _("Too many arguments for --match") + "\n")
            sys.exit(1)
        host = args.match[0]
        fp = args.match[1] if len(args.match) > 1 else None
        try:
            port = int(args.match[2]) if len(args.match) > 2 else 22
            if not (1 <= port <= 65535):
                raise ValueError
        except ValueError:
            sys.stderr.write("[sshcop] " + _("Invalid port number") + "\n")
            sys.exit(1)
        proxy = OutboundProxy(cfg, matcher, resolver, logger=audit)
        host_matcher = HostMatcher(proxy, resolver, logger=audit)
        sys.exit(0 if host_matcher.probe(host, expected_fp=fp, port=port, quiet=args.quiet) else 1)

    elif args.explain:
        inbound = InboundPolicy(cfg, matcher, resolver, logger=audit)
        outbound = OutboundProxy(cfg, matcher, resolver, logger=audit)
        explainer = HostExplainer(inbound, outbound, resolver)
        explainer.explain(args.explain)


if __name__ == "__main__":
    main()
