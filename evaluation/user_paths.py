"""User-home path patterns shared by the anonymous exporter and the commit-hygiene check.

A user-home path names a workstation account: a Windows drive path (backslashes, JSON-escaped doubled backslashes, or
slashes), the Git Bash and WSL forms of a Windows home (a one-letter drive folder, optionally under mnt, then the
home folder and NAME), or a macOS home (the root home folder and NAME). The account segment must start with a letter or digit, so regular expressions that name the home
folder and the "<user>" placeholder never match. No account name is written here.

Every pattern captures the path up to the account in group 1; compile it with re.IGNORECASE (the macOS and Git Bash
forms keep a case-sensitive home folder, so web routes such as "/users/me" stay).
"""
from __future__ import annotations

import re

PLACEHOLDER_USER = "<user>"
HOME_FOLDER = "Users"
HOME_ROOT = "/" + HOME_FOLDER
USER_SEGMENT = r"[A-Za-z0-9][A-Za-z0-9._-]*"
# A drive letter that is not the tail of a word, so the "s:" of "https://" never starts a path.
DRIVE_LETTER = r"(?<![A-Za-z0-9])[A-Za-z]:"

HOME_PATTERNS = [
    r"(" + DRIVE_LETTER + r"(?:\\|/)+" + HOME_FOLDER + r"(?:\\|/)+)" + USER_SEGMENT,
    # Git Bash and WSL forms of a Windows home: a one-letter drive folder (optionally under mnt), the home folder, NAME.
    r"(?<![A-Za-z0-9_.\-])((?:/mnt)?/[A-Za-z](?-i:" + HOME_ROOT + "/))" + USER_SEGMENT,
    # Case-sensitive: a macOS home is the root folder plus NAME; web routes such as "/users/me" stay.
    r"(?<![A-Za-z0-9_.\-])((?-i:" + HOME_ROOT + "/))" + USER_SEGMENT,
]
# Any user-home path (for detection; use HOME_PATTERNS one by one to rewrite).
HOME_RE = re.compile("|".join("(?:" + p + ")" for p in HOME_PATTERNS), re.IGNORECASE)
