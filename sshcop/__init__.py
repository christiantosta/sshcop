# -*- coding: utf-8 -*-
## @file __init__.py
#  @brief Package metadata and internationalization setup for sshcop.
#
#  SPDX-FileCopyrightText: 2026 Christian Tosta
#  SPDX-License-Identifier: GPL-3.0-only

import gettext
import os
import sys

__version__ = "1.0.0"

_BASE_PREFIX = os.path.dirname(os.path.dirname(os.path.abspath(sys.executable)))
LOCALE_DIR = os.path.join(_BASE_PREFIX, "share", "locale")
if not os.path.isdir(LOCALE_DIR):
    LOCALE_DIR = "/usr/share/locale"

translation = gettext.translation("sshcop", localedir=LOCALE_DIR, fallback=True)
_ = translation.gettext
