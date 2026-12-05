# -*- coding: utf-8 -*-
## @file audit.py
#  @brief Centralized syslog/journald auditing logger for sshcop.
#
#  SPDX-FileCopyrightText: 2026 Christian Tosta
#  SPDX-License-Identifier: GPL-3.0-only

import syslog


class AuditLogger:
    def __init__(self, ident="sshcop", facility=None):
        if facility is None:
            facility = getattr(syslog, "LOG_AUTHPRIV", syslog.LOG_AUTH)
        self.ident = ident
        self.facility = facility
        self._opened = False

    def _ensure_open(self):
        if not self._opened:
            syslog.openlog(self.ident, syslog.LOG_PID, self.facility)
            self._opened = True

    @staticmethod
    def _sanitize(msg):
        return str(msg).replace("\n", "\\n").replace("\r", "\\r").replace("\x00", "")

    def log(self, msg, level=syslog.LOG_INFO):
        self._ensure_open()
        syslog.syslog(level, self._sanitize(msg))

    def info(self, msg):
        self.log(msg, syslog.LOG_INFO)

    def warning(self, msg):
        self.log(msg, syslog.LOG_WARNING)

    def error(self, msg):
        self.log(msg, syslog.LOG_ERR)


# Default singleton instance and helper wrapper
default_logger = AuditLogger()


def audit_log(msg, level=syslog.LOG_INFO):
    default_logger.log(msg, level)
