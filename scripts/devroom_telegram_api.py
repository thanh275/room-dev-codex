"""Small, transport-only Telegram Bot API client.

This module intentionally owns no polling loop, retry scheduler, or persisted
state. Callers decide when to retry and use ``TelegramError.retry_after`` and
``TelegramError.ambiguous`` to make that decision.
"""

from __future__ import annotations

import http.client
import json
import math
import mimetypes
import os
import re
import secrets
import socket
import ssl
import stat
import urllib.error
import urllib.request
from pathlib import Path
from typing import Mapping, Optional, Tuple, Union


ALLOWED_METHODS = frozenset(
    ("getMe", "getUpdates", "sendMessage", "editMessageText", "sendDocument", "answerCallbackQuery", "editMessageReplyMarkup",
     "getFile", "getMyCommands", "setMyCommands")
)

_API_BASE = "https://api.telegram.org"
_REQUEST_TIMEOUT = 45.0
_MAX_RESPONSE_BYTES = 16 * 1024 * 1024
_TOKEN_FILENAME = "telegram_token.txt"
_TOKEN_FILE_LIMIT = 4096

_TOKEN_FULL_RE = re.compile(
    r"[1-9][0-9]{0,19}:[A-Za-z0-9_-]{35}",
    re.ASCII,
)
_TOKEN_BYTES_RE = re.compile(
    rb"(?<!\d)[1-9][0-9]{0,19}:[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])"
)


class TelegramError(Exception):
    """Sanitized Telegram API or transport error.

    ``retry_after`` is either ``None`` or a non-negative float.
    ``ambiguous`` is true when the request may have reached Telegram but its
    outcome could not be established safely.
    """

    def __init__(
        self,
        message: str = "Telegram API request failed",
        *,
        retry_after: Optional[Union[int, float]] = None,
        ambiguous: bool = False,
        status_code: Optional[int] = None,
    ) -> None:
        super().__init__(str(message))
        self.retry_after = _normalize_retry_after(retry_after)
        self.ambiguous = bool(ambiguous)
        self.status_code = status_code if isinstance(status_code, int) else None


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _normalize_retry_after(value) -> Optional[float]:
    if value is None or isinstance(value, bool):
        return None
    try:
        result = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    if result < 0 or not math.isfinite(result):
        return None
    return result


def _retry_after_from_payload(payload) -> Optional[float]:
    try:
        parameters = payload.get("parameters")
        if isinstance(parameters, Mapping):
            return _normalize_retry_after(parameters.get("retry_after"))
    except Exception:
        return None
    return None


def _retry_after_from_headers(headers) -> Optional[float]:
    try:
        value = headers.get("Retry-After")
        return _normalize_retry_after(value)
    except Exception:
        return None


def _api_error(
    status_code: int,
    *,
    retry_after: Optional[float] = None,
) -> TelegramError:
    if status_code == 429:
        message = "Telegram API rate limit exceeded"
    elif 300 <= status_code < 400:
        message = "Telegram API redirect was not followed"
    elif 500 <= status_code < 600:
        message = "Telegram API server error; request outcome is uncertain"
    else:
        message = "Telegram API request rejected"
    return TelegramError(
        message,
        retry_after=retry_after,
        ambiguous=500 <= status_code < 600,
        status_code=status_code,
    )


def _decode_json_object(raw: bytes):
    try:
        payload = json.loads(raw)
    except (TypeError, ValueError, UnicodeDecodeError):
        return None
    return payload if isinstance(payload, dict) else None


def _response_status(response) -> int:
    value = getattr(response, "status", None)
    if value is None:
        value = response.getcode()
    return int(value)


def _build_opener():
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _NoRedirectHandler(),
    )


def _execute_request(request: urllib.request.Request):
    """Return ``(result, error)`` with exactly one non-None value."""

    try:
        opener = _build_opener()
        with opener.open(request, timeout=_REQUEST_TIMEOUT) as response:
            status_code = _response_status(response)
            raw = response.read(_MAX_RESPONSE_BYTES + 1)

        if len(raw) > _MAX_RESPONSE_BYTES:
            return None, TelegramError(
                "Telegram API response exceeded the safety limit",
                ambiguous=True,
                status_code=status_code,
            )

        payload = _decode_json_object(raw)
        if not 200 <= status_code < 300:
            retry_after = (
                _retry_after_from_payload(payload)
                if payload is not None
                else None
            )
            return None, _api_error(
                status_code,
                retry_after=retry_after,
            )

        if payload is None:
            return None, TelegramError(
                "Telegram API returned an unreadable response",
                ambiguous=True,
                status_code=status_code,
            )

        if payload.get("ok") is True:
            return payload.get("result"), None

        error_code = payload.get("error_code")
        effective_status = (
            error_code
            if isinstance(error_code, int) and not isinstance(error_code, bool)
            else status_code
        )
        return None, _api_error(
            effective_status,
            retry_after=_retry_after_from_payload(payload),
        )

    except urllib.error.HTTPError as exc:
        status_code = int(exc.code)
        raw = b""
        try:
            raw = exc.read(_MAX_RESPONSE_BYTES + 1)
        except Exception:
            raw = b""
        retry_after = _retry_after_from_headers(exc.headers)
        if len(raw) <= _MAX_RESPONSE_BYTES:
            payload = _decode_json_object(raw)
            body_retry_after = _retry_after_from_payload(payload)
            if body_retry_after is not None:
                retry_after = body_retry_after
        try:
            exc.close()
        except Exception:
            pass
        return None, _api_error(status_code, retry_after=retry_after)

    except urllib.error.URLError as exc:
        if isinstance(exc.reason, (socket.gaierror, ConnectionRefusedError)):
            return None, TelegramError("Telegram connection unavailable", retry_after=10)
        return None, TelegramError("Telegram API network outcome is uncertain", ambiguous=True)

    except (
        socket.timeout,
        TimeoutError,
        ssl.SSLError,
        ConnectionError,
        http.client.HTTPException,
        OSError,
    ):
        return None, TelegramError(
            "Telegram API network outcome is uncertain",
            ambiguous=True,
        )

    except Exception:
        return None, TelegramError(
            "Telegram API transport failed without a confirmed response",
            ambiguous=True,
        )


def _multipart_value(value) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return value
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("non-finite multipart value")
        return repr(value)
    if isinstance(value, (dict, list, tuple)):
        return json.dumps(
            value,
            ensure_ascii=False,
            separators=(",", ":"),
            allow_nan=False,
        )
    if isinstance(value, bytes):
        return value.decode("utf-8")
    raise TypeError("unsupported multipart value")


def _escape_disposition(value: str) -> str:
    if "\r" in value or "\n" in value or "\x00" in value:
        raise ValueError("invalid multipart header value")
    return value.replace("\\", "\\\\").replace('"', '\\"')


def _json_body(data: Mapping) -> Optional[bytes]:
    try:
        return json.dumps(
            dict(data),
            ensure_ascii=False,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    except Exception:
        return None


def _multipart_body(
    data: Mapping,
    document: Tuple[str, bytes],
) -> Optional[Tuple[bytes, str]]:
    filename, content = document
    boundary = "devroom-" + secrets.token_hex(16)
    boundary_bytes = boundary.encode("ascii")
    body = bytearray()

    try:
        for key, value in data.items():
            if key == "document":
                continue
            encoded = _multipart_value(value)
            if encoded is None:
                continue
            name = _escape_disposition(str(key))
            body.extend(b"--" + boundary_bytes + b"\r\n")
            body.extend(
                (
                    'Content-Disposition: form-data; name="%s"\r\n\r\n'
                    % name
                ).encode("utf-8")
            )
            body.extend(encoded.encode("utf-8"))
            body.extend(b"\r\n")

        safe_filename = _escape_disposition(filename)
        content_type = mimetypes.guess_type(filename)[0]
        if not content_type or "\r" in content_type or "\n" in content_type:
            content_type = "application/octet-stream"

        body.extend(b"--" + boundary_bytes + b"\r\n")
        body.extend(
            (
                'Content-Disposition: form-data; name="document"; '
                'filename="%s"\r\n'
                % safe_filename
            ).encode("utf-8")
        )
        body.extend(("Content-Type: %s\r\n\r\n" % content_type).encode("ascii"))
        body.extend(content)
        body.extend(b"\r\n--" + boundary_bytes + b"--\r\n")
    except Exception:
        return None

    return bytes(body), "multipart/form-data; boundary=" + boundary


class TelegramAPI:
    """Transport client for a fixed allowlist of Telegram Bot API methods."""

    __slots__ = ("_token",)

    def __init__(self, token: str) -> None:
        if (
            not isinstance(token, str)
            or _TOKEN_FULL_RE.fullmatch(token) is None
        ):
            raise TelegramError("Invalid Telegram bot token")
        self._token = token

    def call(
        self,
        method: str,
        data: Optional[Mapping] = None,
        *,
        document: Optional[Tuple[str, bytes]] = None,
    ):
        if method not in ALLOWED_METHODS:
            raise TelegramError("Unsupported Telegram API method")
        if data is None:
            payload = {}
        elif isinstance(data, Mapping):
            payload = dict(data)
        else:
            raise TelegramError("Telegram request data must be a mapping")

        if document is None:
            body = _json_body(payload)
            if body is None:
                raise TelegramError(
                    "Telegram request data is not JSON serializable"
                )
            content_type = "application/json"
        else:
            if (
                not isinstance(document, tuple)
                or len(document) != 2
                or not isinstance(document[0], str)
                or not document[0]
                or not isinstance(document[1], bytes)
            ):
                raise TelegramError(
                    "Telegram document must be a (filename, bytes) pair"
                )
            encoded = _multipart_body(payload, document)
            if encoded is None:
                raise TelegramError(
                    "Telegram multipart request could not be encoded"
                )
            body, content_type = encoded

        endpoint = _API_BASE + "/bot" + self._token + "/" + method
        request = urllib.request.Request(
            endpoint,
            data=body,
            headers={
                "Content-Type": content_type,
                "Accept": "application/json",
                "User-Agent": "devroom-telegram-api/1",
            },
            method="POST",
        )
        result, error = _execute_request(request)
        if error is not None:
            raise error from None
        return result

    def download_file(self, file_id: str, maximum_bytes: int, *, stop=None) -> bytes:
        if not isinstance(file_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,512}", file_id):
            raise TelegramError("Invalid Telegram file reference")
        file = self.call("getFile", {"file_id": file_id})
        if not isinstance(file, dict):
            raise TelegramError("Missing Telegram file information")
        path, size = file.get("file_path"), file.get("file_size")
        if (not isinstance(path, str) or len(path) > 512
                or not re.fullmatch(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*", path)
                or any(part in {".", ".."} for part in path.split("/"))
                or type(size) is not int or not 0 < size <= maximum_bytes):
            raise TelegramError("Telegram file is unavailable or exceeds the download limit")
        if stop is not None and stop.is_set():
            raise TelegramError("Telegram file transfer interrupted", ambiguous=True)
        endpoint = _API_BASE + "/file/bot" + self._token + "/" + path
        try:
            request = urllib.request.Request(endpoint, headers={"User-Agent": "devroom-telegram-api/1"})
            with _build_opener().open(request, timeout=_REQUEST_TIMEOUT) as response:
                data = response.read(maximum_bytes + 1)
        except urllib.error.HTTPError as exc:
            raise TelegramError("Telegram file download failed", status_code=exc.code) from None
        except (OSError, ValueError, http.client.HTTPException):
            raise TelegramError("Telegram file download did not complete", ambiguous=True) from None
        if len(data) != size:
            raise TelegramError("Telegram file download had an unexpected size", ambiguous=True)
        return data


def _read_token_secure(root: Path) -> Optional[str]:
    descriptor = None
    try:
        token_path = Path(root) / _TOKEN_FILENAME
        no_follow = getattr(os, "O_NOFOLLOW", None)
        get_effective_uid = getattr(os, "geteuid", None)
        if no_follow is None or get_effective_uid is None:
            return None

        flags = os.O_RDONLY | no_follow
        close_on_exec = getattr(os, "O_CLOEXEC", 0)
        flags |= close_on_exec
        descriptor = os.open(str(token_path), flags)
        file_stat = os.fstat(descriptor)

        if not stat.S_ISREG(file_stat.st_mode):
            return None
        if file_stat.st_uid != get_effective_uid():
            return None
        if stat.S_IMODE(file_stat.st_mode) & ~0o600:
            return None
        if file_stat.st_size > _TOKEN_FILE_LIMIT:
            return None

        chunks = []
        total = 0
        while total <= _TOKEN_FILE_LIMIT:
            chunk = os.read(descriptor, _TOKEN_FILE_LIMIT + 1 - total)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > _TOKEN_FILE_LIMIT:
            return None

        token = b"".join(chunks).decode("ascii").strip()
        if _TOKEN_FULL_RE.fullmatch(token) is None:
            return None
        return token
    except Exception:
        return None
    finally:
        if descriptor is not None:
            try:
                os.close(descriptor)
            except Exception:
                pass


def read_token(root: Path) -> str:
    """Read ``root/telegram_token.txt`` without following a final symlink."""

    token = _read_token_secure(root)
    if token is None:
        raise TelegramError("Unable to read Telegram token securely")
    return token


def contains_telegram_token(data: bytes) -> bool:
    """Return whether bytes contain a standard Telegram bot credential."""

    if isinstance(data, (bytes, bytearray, memoryview)):
        return _TOKEN_BYTES_RE.search(bytes(data)) is not None
    return False


__all__ = (
    "ALLOWED_METHODS",
    "TelegramAPI",
    "TelegramError",
    "contains_telegram_token",
    "read_token",
)
