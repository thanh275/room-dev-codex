"""Compare macOS process receipts across supported ps locale formats."""

from datetime import datetime
import os
import re


_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
_WEEKDAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")


def ps_environment():
    return dict(os.environ, LC_ALL="C.UTF-8")


def _birth(value):
    parts = value.split() if isinstance(value, str) else []
    if len(parts) != 5:
        return None
    weekday, month, day, clock, year = parts
    if month.isascii() and month.isdecimal():
        month, day = day, month
    if month not in _MONTHS or not re.fullmatch(r"[0-9]{1,2}", day):
        return None
    if not re.fullmatch(r"[0-9]{2}:[0-9]{2}:[0-9]{2}", clock) or not re.fullmatch(r"[0-9]{4}", year):
        return None
    try:
        birth = datetime(int(year), _MONTHS.index(month) + 1, int(day), *map(int, clock.split(":")))
    except ValueError:
        return None
    return birth if _WEEKDAYS[birth.weekday()] == weekday else None


def birth_matches(recorded, observed):
    if not isinstance(recorded, str) or not recorded or not isinstance(observed, str):
        return False
    if recorded == observed:
        return True
    birth = _birth(recorded)
    return birth is not None and birth == _birth(observed)


def fingerprint_key(value):
    parts = value.split(maxsplit=5) if isinstance(value, str) else []
    if len(parts) == 6:
        birth = _birth(" ".join(parts[:5]))
        if birth is not None:
            return birth, parts[5]
    return None, value


def fingerprint_matches(recorded, observed):
    return (
        isinstance(recorded, str) and bool(recorded)
        and isinstance(observed, str) and fingerprint_key(recorded) == fingerprint_key(observed)
    )


def fingerprint_exit_proven(recorded, observed):
    """Use only after a complete probe for the recorded PID."""
    if not isinstance(recorded, str) or not recorded:
        return False
    if observed is None:
        return True
    if not isinstance(observed, str) or not observed:
        return False
    old_birth, _ = fingerprint_key(recorded)
    new_birth, _ = fingerprint_key(observed)
    if old_birth is None and new_birth is None:
        return recorded != observed
    # A changed command with the same birth may be an exec. A legacy
    # unrecognised time format cannot prove either ownership or exit.
    return old_birth is not None and new_birth is not None and old_birth != new_birth
