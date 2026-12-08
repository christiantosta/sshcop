##
# @file sshcop/ui/cli/__init__.py
# @brief CLI package exports for sshcop.
#
# SPDX-FileCopyrightText: 2026 Christian Tosta
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

from sshcop.ui.cli.cli import CommandLineInterface, build_parser

__all__ = ["CommandLineInterface", "build_parser"]
