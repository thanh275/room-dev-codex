"""Shared identifiers and file locks used by BOSS and admission."""
from __future__ import annotations

import contextlib
import fcntl
import os
from pathlib import Path
import re

from devroom_events import EventError

IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")


def identifier(value: str) -> str:
    if not isinstance(value, str) or not IDENTIFIER.fullmatch(value):
        raise EventError("Invalid project identifier")
    return value


def registry_directory(root: Path) -> Path:
    directory = root.resolve() / "runtime" / "boss"
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    return directory


@contextlib.contextmanager
def registry_lock(directory: Path, name: str, *, exclusive: bool = True, nonblocking: bool = False):
    path = directory / f"{name}.lock"
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "rb") as handle:
        flags = fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH
        try:
            fcntl.flock(handle, flags | (fcntl.LOCK_NB if nonblocking else 0))
        except BlockingIOError:
            raise EventError("Project has an active BOSS operation") from None
        yield
