#!/usr/bin/env python3
"""Private bearer-token helper for Codex command-backed provider authentication.

Run --check for metadata only. Normal mode is for Codex's private auth pipe;
never call normal mode in a captured shell/tool session to inspect a key.
Use --scan-file for a no-emit credential scan of already-staged files.

The documented Python API is credential_inventory(root). It returns only
non-secret, ordered metadata for provider-formatted keys. Legacy --slot and
--check behavior remains based on the original non-comment entry position.

Provider failure guidance is based on DeepSeek's API documentation:
https://api-docs.deepseek.com/quick_start/pricing
https://api-docs.deepseek.com/quick_start/rate_limit
https://api-docs.deepseek.com/quick_start/error_codes
https://api-docs.deepseek.com/quick_start/agent_integrations/codex
"""

import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys
import tempfile

MAX_FILE_BYTES = 128 * 1024
MAX_KEY_CHARS = 4096
SCAN_CHUNK_BYTES = 1024 * 1024
PACKAGE_ROOT = Path(__file__).resolve().parents[1]
PRIVATE_SALT_NAME = ".credential-salt"
KEY_ID_PREFIX = "cred_"
PROVIDER_KEY_RE = re.compile(r"^sk-[A-Za-z0-9][A-Za-z0-9._-]{2,}$")
KEY_ID_RE = re.compile(r"^cred_[0-9a-f]{32}$")


class CredentialError(Exception):
    """A safe, non-secret diagnostic."""


def parse_keys(text):
    """Parse synthetic or private text without including its contents in errors."""
    if not isinstance(text, str):
        raise CredentialError("Key input must be UTF-8 text.")
    text = text.lstrip("\ufeff")
    if "\x00" in text:
        raise CredentialError("key.txt contains an invalid NUL character.")
    keys = []
    for line in text.splitlines():
        value = line.strip()
        if not value or value.startswith("#"):
            continue
        if len(value) > MAX_KEY_CHARS or any(c.isspace() for c in value):
            raise CredentialError("A key entry is malformed; use one complete key per line.")
        keys.append(value)
    if not keys:
        raise CredentialError("key.txt has no key entries.")
    return keys


def _read_key_text(root):
    root = Path(root).expanduser()
    if root.is_symlink() or not root.is_dir():
        raise CredentialError("The room root must be an existing directory, not a symlink.")
    key_path = root / "key.txt"
    if not hasattr(os, "O_NOFOLLOW"):
        raise CredentialError("This platform cannot safely open key.txt without following symlinks.")
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    fd = None
    try:
        fd = os.open(str(key_path), flags)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise CredentialError("key.txt must be a regular file with one filesystem link.")
        if info.st_uid != os.getuid():
            raise CredentialError("key.txt must be owned by the current user.")
        if stat.S_IMODE(info.st_mode) & 0o077:
            raise CredentialError("key.txt permissions are too broad; set mode 600, then retry.")
        if info.st_size > MAX_FILE_BYTES:
            raise CredentialError("key.txt exceeds the 128 KiB size limit.")
        parts = []
        remaining = MAX_FILE_BYTES + 1
        while remaining:
            part = os.read(fd, min(remaining, 8192))
            if not part:
                break
            parts.append(part)
            remaining -= len(part)
        raw = b"".join(parts)
        if len(raw) > MAX_FILE_BYTES:
            raise CredentialError("key.txt exceeds the 128 KiB size limit.")
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeError:
            raise CredentialError("key.txt must be UTF-8 text.") from None
        return root, text
    except CredentialError:
        raise
    except OSError:
        raise CredentialError("Cannot read key.txt; check that it exists, is not a symlink, and is readable.") from None
    finally:
        if fd is not None:
            os.close(fd)


def read_keys(root):
    """Return all non-comment entries using the legacy one-based indexing."""
    _, text = _read_key_text(root)
    return parse_keys(text)


def _validate_private_regular_file(path, label):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    except OSError:
        raise CredentialError(f"Cannot inspect the private {label}.") from None
    if not stat.S_ISREG(info.st_mode) or info.st_nlink < 1:
        raise CredentialError(f"The private {label} must be a regular file.")
    if info.st_uid != os.getuid():
        raise CredentialError(f"The private {label} must be owned by the current user.")
    if stat.S_IMODE(info.st_mode) & 0o077:
        raise CredentialError(f"The private {label} permissions are too broad; set mode 600.")
    return True


def _read_salt(path):
    if not hasattr(os, "O_NOFOLLOW"):
        raise CredentialError("This platform cannot safely open the credential salt.")
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    fd = None
    try:
        fd = os.open(str(path), flags)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink < 1:
            raise CredentialError("The private credential salt must be a regular file.")
        if info.st_uid != os.getuid():
            raise CredentialError("The private credential salt must be owned by the current user.")
        if stat.S_IMODE(info.st_mode) & 0o077:
            raise CredentialError("The private credential salt permissions are too broad; set mode 600.")
        if info.st_size != 64:
            raise CredentialError("The private credential salt is malformed.")
        raw = os.read(fd, 65)
        if len(raw) != 64 or not re.fullmatch(rb"[0-9a-f]{64}", raw):
            raise CredentialError("The private credential salt is malformed.")
        return bytes.fromhex(raw.decode("ascii"))
    except CredentialError:
        raise
    except OSError:
        raise CredentialError("Cannot read the private credential salt.") from None
    finally:
        if fd is not None:
            os.close(fd)


def _create_salt_exclusively(path):
    """Publish a complete salt atomically without replacing an existing file."""
    temp_fd = None
    temp_name = None
    try:
        temp_fd, temp_name = tempfile.mkstemp(prefix=f".{PRIVATE_SALT_NAME}.", dir=path.parent)
        os.fchmod(temp_fd, 0o600)
        salt = secrets.token_bytes(32)
        encoded = salt.hex().encode("ascii")
        written = 0
        while written < len(encoded):
            written += os.write(temp_fd, encoded[written:])
        os.fsync(temp_fd)
        try:
            os.link(temp_name, path)
        except FileExistsError:
            return None
        directory_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
        return salt
    except OSError:
        raise CredentialError("Cannot create the private credential salt.") from None
    finally:
        if temp_fd is not None:
            os.close(temp_fd)
        if temp_name is not None:
            try:
                os.unlink(temp_name)
            except FileNotFoundError:
                pass
            except OSError:
                raise CredentialError("Cannot clean up the private credential salt creation.") from None


def _load_or_create_salt(root):
    path = root / PRIVATE_SALT_NAME
    if _validate_private_regular_file(path, "credential salt"):
        return _read_salt(path)
    salt = _create_salt_exclusively(path)
    if salt is not None:
        return salt
    if not _validate_private_regular_file(path, "credential salt"):
        raise CredentialError("Cannot create the private credential salt.")
    return _read_salt(path)


def _key_id(salt, value):
    digest = hmac.new(salt, value.encode("utf-8"), hashlib.sha256).hexdigest()
    return KEY_ID_PREFIX + digest[:32]


def _inventory_with_keys(root):
    root, text = _read_key_text(root)
    if "\x00" in text:
        raise CredentialError("key.txt contains an invalid NUL character.")
    salt = None
    seen = set()
    entries = []
    invalid_count = 0
    duplicate_count = 0
    original_slot = 0
    for line in text.lstrip("\ufeff").splitlines():
        value = line.strip()
        if not value or value.startswith("#"):
            continue
        original_slot += 1
        malformed = (
            len(value) > MAX_KEY_CHARS
            or any(c.isspace() for c in value)
            or PROVIDER_KEY_RE.fullmatch(value) is None
        )
        if malformed:
            invalid_count += 1
            continue
        if value in seen:
            duplicate_count += 1
            continue
        if salt is None:
            salt = _load_or_create_salt(root)
        seen.add(value)
        entries.append(
            {
                "key_id": _key_id(salt, value),
                "credential_slot": original_slot,
                "_value": value,
            }
        )
    return entries, invalid_count, duplicate_count


def credential_inventory(root):
    """Return ordered, non-secret metadata for provider-formatted credentials.

    The result is ``{"credentials": [...], "invalid_count": N,
    "duplicate_count": N}``. Each credential has ``key_id`` and the one-based
    ``credential_slot`` in the original key.txt entry order, including invalid
    entries in slot numbering. Duplicate valid values retain their first slot
    and are omitted from later positions. IDs use a private per-room random
    salt stored in ``.credential-salt`` mode 600; this hidden runtime file must
    never be committed or exported.
    """
    entries, invalid_count, duplicate_count = _inventory_with_keys(root)
    return {
        "credentials": [
            {
                "key_id": entry["key_id"],
                "credential_slot": entry["credential_slot"],
            }
            for entry in entries
        ],
        "invalid_count": invalid_count,
        "duplicate_count": duplicate_count,
    }


def _auth_by_key_id(root, key_id):
    if not isinstance(key_id, str) or KEY_ID_RE.fullmatch(key_id) is None:
        raise CredentialError("The selected key ID is malformed.")
    entries, _, _ = _inventory_with_keys(root)
    for entry in entries:
        if hmac.compare_digest(entry["key_id"], key_id):
            return entry, len(entries)
    raise CredentialError("The selected key ID is not present; the key may have been replaced or removed.")


def _failure_guidance(category):
    if category in {"authentication", "permission", "balance"}:
        action = {
            "authentication": "replace_or_repair_credential",
            "permission": "inspect_provider_permission",
            "balance": "inspect_provider_balance",
        }[category]
        return {
            "category": category,
            "retryable": False,
            "action": action,
            "respect_retry_after": False,
            "backoff": None,
            "initial_delay_seconds": None,
            "max_delay_seconds": None,
            "retry_scope": "none",
            "rotate_or_switch_credentials": False,
        }
    if category in {"rate_limit", "timeout", "overload", "network"}:
        max_delay = 60 if category in {"rate_limit", "overload"} else 30
        return {
            "category": category,
            "retryable": True,
            "action": "backoff_before_caller_reschedules",
            "respect_retry_after": category in {"rate_limit", "overload"},
            "backoff": "bounded_exponential",
            "initial_delay_seconds": 1,
            "max_delay_seconds": max_delay,
            "retry_scope": "caller_scheduling_only",
            "rotate_or_switch_credentials": False,
        }
    return {
        "category": "unknown",
        "retryable": False,
        "action": "inspect_safe_provider_error_metadata",
        "respect_retry_after": False,
        "backoff": None,
        "initial_delay_seconds": None,
        "max_delay_seconds": None,
        "retry_scope": "none",
        "rotate_or_switch_credentials": False,
    }


def classify_provider_failure(http_status=None, error_kind=None):
    """Classify safe provider error metadata without retrying or rotating keys.

    The caller may apply bounded backoff only when ``retryable`` is true, should
    honor Retry-After for rate-limit/overload responses, and owns any later
    scheduling decision. This helper never retries a turn/request and never
    recommends rotating credentials to evade account limits. See the DeepSeek
    documentation links in the module docstring for pricing, limits, errors,
    and Codex integration.
    """
    status = None
    if http_status is not None:
        if isinstance(http_status, bool):
            raise ValueError("http_status must be an integer HTTP status.")
        try:
            status = int(http_status)
        except (TypeError, ValueError):
            raise ValueError("http_status must be an integer HTTP status.") from None
        if status < 100 or status > 599:
            raise ValueError("http_status must be between 100 and 599.")

    kind = ""
    if error_kind is not None:
        kind = str(error_kind).strip().lower().replace("-", "_").replace(" ", "_")
    kind_tokens = set(part for part in kind.split("_") if part)
    category = None
    if (
        kind_tokens & {"auth", "authentication", "credential", "credentials", "unauthorized"}
        or "invalid_api_key" in kind
        or "api_key_invalid" in kind
    ):
        category = "authentication"
    elif kind_tokens & {"balance", "billing", "insufficient", "quota"}:
        category = "balance"
    elif kind_tokens & {"permission", "forbidden", "access"}:
        category = "permission"
    elif kind_tokens & {"rate", "ratelimit", "throttle", "throttled"} or "rate_limit" in kind:
        category = "rate_limit"
    elif kind_tokens & {"timeout", "timedout", "deadline"} or "timed_out" in kind:
        category = "timeout"
    elif kind_tokens & {"network", "connection", "dns", "socket", "offline"}:
        category = "network"
    elif kind_tokens & {"overload", "overloaded", "unavailable"}:
        category = "overload"

    if category is None:
        status_categories = {
            401: "authentication",
            402: "balance",
            403: "permission",
            408: "timeout",
            429: "rate_limit",
            503: "overload",
            504: "timeout",
            529: "overload",
        }
        category = status_categories.get(status, "unknown")
    return _failure_guidance(category)


def file_contains_any_key(path, key_bytes):
    """Return whether a regular file contains any complete key without emitting it."""
    if not hasattr(os, "O_NOFOLLOW"):
        raise CredentialError("This platform cannot safely scan files without following symlinks.")
    if not key_bytes:
        raise CredentialError("No credentials are available for scanning.")
    max_key_length = max(len(key) for key in key_bytes)
    overlap_length = max(0, max_key_length - 1)
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    fd = None
    try:
        fd = os.open(str(path), flags)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise CredentialError("A scan target is not a regular file.")
        tail = b""
        while True:
            chunk = os.read(fd, SCAN_CHUNK_BYTES)
            if not chunk:
                return False
            window = tail + chunk
            if any(key in window for key in key_bytes):
                return True
            tail = window[-overlap_length:] if overlap_length else b""
    except CredentialError:
        raise
    except OSError:
        raise CredentialError("Cannot scan one or more files safely.") from None
    finally:
        if fd is not None:
            os.close(fd)


def scan_files(paths, keys):
    """Scan every path, stopping on the first match without revealing it."""
    key_bytes = [key.encode("utf-8") for key in keys]
    for path in paths:
        if file_contains_any_key(path, key_bytes):
            return False
    return True


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Codex DeepSeek credential helper; diagnostics and scans never output keys."
    )
    selector = parser.add_mutually_exclusive_group()
    selector.add_argument(
        "--slot",
        type=int,
        default=1,
        help="One-based raw key entry index, including invalid entries (default: 1).",
    )
    selector.add_argument(
        "--key-id",
        help="Stable inventory key ID; rejects a replaced or removed key.",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Print key count and selected credential validity without a key value.",
    )
    parser.add_argument("--root", type=Path, default=PACKAGE_ROOT, help="Room root; mainly for synthetic tests.")
    parser.add_argument(
        "--scan-file",
        action="append",
        default=[],
        metavar="PATH",
        help="Scan staged file bytes for any complete key; repeat for multiple files.",
    )
    args = parser.parse_args(argv)
    try:
        if args.check and args.scan_file:
            raise CredentialError("Choose either --check or --scan-file, not both.")
        if args.key_id and args.scan_file:
            raise CredentialError("Choose either --key-id or --scan-file, not both.")
        if args.scan_file:
            keys = read_keys(args.root)
            if not scan_files(args.scan_file, keys):
                print(
                    "Credential helper: scan rejected content; no paths or credential values were printed.",
                    file=sys.stderr,
                )
                return 2
            print(json.dumps({"status": "CLEAN", "files_scanned": len(args.scan_file)}))
            return 0
        if args.key_id:
            entry, key_count = _auth_by_key_id(args.root, args.key_id)
            if args.check:
                print(
                    json.dumps(
                        {
                            "status": "OK",
                            "key_count": key_count,
                            "selected_slot": entry["credential_slot"],
                            "key_id": entry["key_id"],
                        }
                    )
                )
            else:
                if sys.stdout.isatty():
                    raise CredentialError("Refusing to print a key to a terminal. Use --check for diagnostics.")
                sys.stdout.write(entry["_value"] + "\n")
                sys.stdout.flush()
            return 0
        if args.slot < 1:
            raise CredentialError("The key slot must be at least 1.")
        if not args.check and sys.stdout.isatty():
            raise CredentialError("Refusing to print a key to a terminal. Use --check for diagnostics.")
        keys = read_keys(args.root)
        if args.slot > len(keys):
            raise CredentialError("The selected key slot does not exist.")
        if args.check:
            print(json.dumps({"status": "OK", "key_count": len(keys), "selected_slot": args.slot}))
        else:
            sys.stdout.write(keys[args.slot - 1] + "\n")
            sys.stdout.flush()
        return 0
    except CredentialError as exc:
        print("Credential helper: " + str(exc), file=sys.stderr)
        return 2
    except (OSError, ValueError):
        print("Credential helper: operation failed; no credential details were printed.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
