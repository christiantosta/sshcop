##
# @file sshcop/main.py
# @brief Package entry point for sshcop CLI and runtime modes.
#
# SPDX-FileCopyrightText: 2026 Christian Tosta
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import sys
from collections.abc import Sequence

from sshcop.ui.cli import CommandLineInterface


def main(argv: Sequence[str] | None = None) -> int:
    cli = CommandLineInterface()
    try:
        return int(cli.main(argv))
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
