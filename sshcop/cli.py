# -*- coding: utf-8 -*-
## @file cli.py
#  @brief Command-line interface parser for sshcop.
#
#  SPDX-FileCopyrightText: 2026 Christian Tosta
#  SPDX-License-Identifier: GPL-3.0-only

import argparse
from sshcop import __version__, _


def build_parser():
    parser = argparse.ArgumentParser(
        prog="sshcop",
        description=_("Bidirectional network policy engine and smart proxy for OpenSSH."),
    )
    parser.add_argument(
        "-v", "--version",
        action="version",
        version=f"%(prog)s {__version__}",
        help=_("Show program version number and exit."),
    )
    parser.add_argument(
        "-c", "--config",
        action="append",
        metavar="PATH[:PATH...]",
        default=None,
        help=_(
            "Configuration YAML file path(s), separated by ':' or repeated "
            "(default: /etc/sshcop/config.yaml with conf.d and user overrides)."
        ),
    )
    parser.add_argument(
        "-q", "--quiet",
        action="store_true",
        help=_("Suppress non-error console output (useful for PAM or Match exec)."),
    )

    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "-i", "--inbound",
        nargs="*",
        metavar="ARG",
        help=_("Validate inbound SSH session: [IP [USER]] (falls back to PAM_RHOST / PAM_USER)."),
    )
    group.add_argument(
        "-o", "--outbound",
        nargs=2,
        metavar=("HOST", "PORT"),
        help=_("Act as OpenSSH ProxyCommand for HOST and PORT."),
    )
    group.add_argument(
        "-m", "--match",
        nargs="+",
        metavar="ARG",
        help=_("Check reachability and host key for HOST [FINGERPRINT [PORT]] (for Match exec)."),
    )
    group.add_argument(
        "-e", "--explain",
        metavar="HOST",
        help=_("Explain DNS resolution, network priority, and policy evaluation for HOST."),
    )
    group.add_argument(
        "-t", "--check",
        action="store_true",
        help=_("Validate configuration syntax, JSON schema, CIDRs, and GeoIP database."),
    )
    group.add_argument(
        "-d", "--dump",
        action="store_true",
        help=_("Dump the merged effective YAML configuration and exit."),
    )
    return parser

class CommandLineInterface:
    def __init__(self):
        self.parser = build_parser()

    def parse(self, argv=None):
        return self.parser.parse_args(argv)
