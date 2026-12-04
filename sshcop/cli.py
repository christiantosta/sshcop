# -*- coding: utf-8 -*-
## @file cli.py
#  @brief Command-line argument parser and validation for sshcop.
#
#  SPDX-FileCopyrightText: 2026 Christian Tosta
#  SPDX-License-Identifier: GPL-3.0-only

import argparse
from sshcop import __version__, _

DEFAULT_CONFIG_PATH = "/etc/sshcop/config.yaml"


class CommandLineInterface:
    def __init__(self):
        self.parser = self._build_parser()

    def _build_parser(self):
        parser = argparse.ArgumentParser(
            prog="sshcop",
            description=_("Policy engine and intelligent network filter for SSH connections (Inbound/Outbound).")
        )
        parser.add_argument(
            "-v", "--version",
            action="version",
            version=f"%(prog)s {__version__}"
        )
        parser.add_argument(
            "-c", "--config",
            default=DEFAULT_CONFIG_PATH,
            metavar="FILE",
            help=_("Path to the YAML configuration file (default: {path})").format(path=DEFAULT_CONFIG_PATH)
        )
        parser.add_argument(
            "-q", "--quiet",
            action="store_true",
            help=_("Suppress human-readable terminal output (rely on exit codes and syslog only)")
        )

        mode = parser.add_mutually_exclusive_group(required=True)
        mode.add_argument(
            "-i", "--inbound",
            nargs="*",
            metavar=("IP", "USER"),
            help=_("Validate inbound connection via PAM_RHOST/PAM_USER or given IP and optional USER")
        )
        mode.add_argument(
            "-o", "--outbound",
            nargs=2,
            metavar=("HOST", "PORT"),
            help=_("Act as ProxyCommand to validate and connect to target")
        )
        mode.add_argument(
            "-m", "--match",
            nargs="+",
            metavar=("HOST", "FINGERPRINT"),
            help=_("Probe host reachability and optional SSH fingerprint (replaces check-host.sh)")
        )
        mode.add_argument(
            "-e", "--explain",
            metavar="HOST",
            help=_("Audit resolution, priority sorting, and permissions for a host")
        )
        mode.add_argument(
            "-t", "--check",
            action="store_true",
            help=_("Validate configuration syntax, CIDR ranges, tokens, and GeoIP database")
        )

        return parser

    def parse(self, argv=None):
        return self.parser.parse_args(argv)
