# -*- coding: utf-8 -*-
## @file __init__.py
#  @brief Package metadata, FHS directory resolution, and internationalization setup for sshcop.
#
#  SPDX-FileCopyrightText: 2026 Christian Tosta
#  SPDX-License-Identifier: GPL-3.0-only

import gettext
import os
import sysconfig

__version__ = "2.0.0"

_PKG_DIR = os.path.dirname(os.path.abspath(__file__))
_REPO_ROOT = os.path.dirname(_PKG_DIR)
_DATA_PREFIX = sysconfig.get_path("data") or "/usr"

LOCALE_DIR = os.path.join(_DATA_PREFIX, "share", "locale")
if not os.path.isdir(LOCALE_DIR):
    LOCALE_DIR = os.path.join("/usr", "share", "locale")

SCHEMA_PATH = os.environ.get("SSHCOP_SCHEMA_PATH") or (
    os.path.join(_REPO_ROOT, "schemas", "config.schema.json")
    if os.path.isfile(os.path.join(_REPO_ROOT, "schemas", "config.schema.json"))
    else os.path.join(_DATA_PREFIX, "share", "sshcop", "schemas", "config.schema.json")
)

SYSTEM_CONFIG_DIR = os.environ.get("SSHCOP_SYSCONFDIR") or os.path.join(
    os.sep, "etc", "sshcop"
)

translation = gettext.translation("sshcop", localedir=LOCALE_DIR, fallback=True)
_ = translation.gettext
