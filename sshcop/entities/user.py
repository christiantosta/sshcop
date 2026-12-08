##
# @file sshcop/entities/user.py
# @brief Local user and @group selector entity for SSHCop inbound access policies.
#
# SPDX-FileCopyrightText: 2026 Christian Tosta
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

from collections.abc import Callable, Iterable


class UserEntity:
    """Local user and @group selector evaluated during inbound SSH authentication.

    In the SSHCop context, user entries represent local system accounts (such as
    ``root`` or ``nobody``), Unix groups prefixed with ``@`` (such as ``@wheel``,
    ``@adm``, or ``@sudo``), or negated entries prefixed with ``!``. Group
    membership resolution against the OS/NSS database can be injected via a
    resolver or callable so the entity stays pure and fast to test.
    """

    DEFAULT_DENY_ENTRIES: tuple[str, ...] = ("root", "nobody")
    DEFAULT_ALLOW_ENTRIES: tuple[str, ...] = ("@wheel", "@sudo")

    def __init__(
        self,
        entries: Iterable[str] | None = None,
        group_resolver: Callable[[str, str], bool] | None = None,
    ) -> None:
        raw_entries = self.DEFAULT_DENY_ENTRIES if entries is None else entries
        self.entries: list[str] = [
            str(e).strip()
            for e in (raw_entries or ())
            if isinstance(e, str) and e.strip()
        ]
        self._group_resolver: Callable[[str, str], bool] | None = group_resolver

    @classmethod
    def default_deny(
        cls, group_resolver: Callable[[str, str], bool] | None = None
    ) -> UserEntity:
        return cls(entries=cls.DEFAULT_DENY_ENTRIES, group_resolver=group_resolver)

    @classmethod
    def default_allow(
        cls, group_resolver: Callable[[str, str], bool] | None = None
    ) -> UserEntity:
        return cls(entries=cls.DEFAULT_ALLOW_ENTRIES, group_resolver=group_resolver)

    def _user_in_group(self, username: str, group_name: str) -> bool:
        if callable(self._group_resolver):
            return bool(self._group_resolver(username, group_name))
        return False

    def matches(self, username: str | None) -> bool:
        if not username or not isinstance(username, str) or not self.entries:
            return False
        user = username.strip()
        if not user:
            return False

        for entry in self.entries:
            negated = entry.startswith("!")
            target = entry[1:].strip() if negated else entry
            if not target:
                continue

            if target.startswith("@"):
                group_name = target[1:].strip()
                matched = bool(group_name) and self._user_in_group(user, group_name)
            else:
                matched = user == target

            if negated:
                if not matched:
                    return True
            elif matched:
                return True

        return False
