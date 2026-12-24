#!/usr/bin/env python3
"""Validate and pin explicitly approved files for Telegram delivery."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import stat
import struct
import tempfile
import unicodedata
import zipfile
import zlib


if __package__:
    from . import export_handover
    from .devroom_telegram_api import contains_telegram_token
else:
    import export_handover
    from devroom_telegram_api import contains_telegram_token


ALLOWLIST_NAME = "telegram-allowlist.json"
MAX_REPORT_BYTES = 1024 * 1024
MAX_ALLOWLIST_BYTES = 1024 * 1024
PROJECT_ID_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
SAFE_ERROR_MESSAGE = "The report is not available for Telegram delivery."


class ReportError(Exception):
    """A delivery-safe report error that contains no sensitive details."""


class ReportTooLarge(ReportError):
    """An allowlisted report exceeds the room attachment limit."""


def _fail():
    raise ReportError(SAFE_ERROR_MESSAGE)


def _validate_identifier(project_id):
    if (
        not isinstance(project_id, str)
        or PROJECT_ID_PATTERN.fullmatch(project_id) is None
    ):
        _fail()
    return project_id


def _validate_root(root):
    try:
        root = Path(root).expanduser().absolute()
        info = os.lstat(root)
    except (OSError, TypeError, ValueError):
        _fail()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        _fail()
    return root


def report_document(root: Path, project_id: str, relative_path: str) -> tuple[str, bytes]:
    """Return the legacy allowlisted Markdown report with its existing size limit."""
    try:
        root = _validate_root(root)
        project = _validate_identifier(project_id)
        relative = _artifact_path(relative_path)
        if relative.suffix.casefold() != ".md" or relative.as_posix() not in _attachment_allowlist(root, project):
            _fail()
        with _owned_directory(root, ("PROJECTS", project, "reports", *relative.parts[:-1])) as source:
            data = _read_owned_file(source, relative.name, MAX_REPORT_BYTES)
        _scan_artifact(root, None, relative.name, data, MAX_REPORT_BYTES)
        return relative.name, data
    except AttachmentError as error:
        if error.code == "size":
            raise ReportTooLarge(SAFE_ERROR_MESSAGE) from None
        raise ReportError(SAFE_ERROR_MESSAGE) from None
    except (OSError, ValueError, OverflowError, RecursionError):
        raise ReportError(SAFE_ERROR_MESSAGE) from None


# The cloud API has separate sendDocument and getFile ceilings. This room can
# set a lower byte budget without changing the supported transport.
TELEGRAM_CLOUD_UPLOAD_MAX = 50_000_000
TELEGRAM_CLOUD_DOWNLOAD_MAX = 20_000_000
ATTACHMENT_LIMIT_ENV = "TELEGRAM_ATTACHMENT_MAX_BYTES"
MAX_ARCHIVE_EXPANDED = 80 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 512
ATTACHMENT_TYPES = {
    ".md": "text/markdown", ".txt": "text/plain", ".zip": "application/zip", ".sha256": "text/plain",
    ".json": "application/json", ".pdf": "application/pdf", ".png": "image/png",
    ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".webp": "image/webp",
}
SENSITIVE_COMPONENTS = {
    "auth", "config", "credentials", "info_test.txt", "sessions", "session", "rollouts",
    "logs", "raw", "source", "src", "history.json", "history.jsonl", "state.json",
}
ARTIFACT_ERRORS = {
    "path": "Đường dẫn hoặc tên tệp không được phép.",
    "allowlist": "Tệp chưa có trong danh sách cho phép gửi của dự án.",
    "missing": "Tệp không có trong thư mục báo cáo của dự án.",
    "type": "Định dạng tệp không được hỗ trợ.",
    "size": "Tệp vượt giới hạn dung lượng đã cấu hình của phòng Dev.",
    "content": "Nội dung tệp không phù hợp với định dạng đã khai báo.",
    "archive": "ZIP chứa nội dung hoặc cấu trúc không được phép.",
    "secret": "Tệp không qua kiểm tra thông tin nhạy cảm.",
    "storage": "Không thể lưu hoặc xác minh bản tệp dành cho Telegram.",
    "duplicate": "Tệp đã có trong cùng thông báo.",
}
ARTIFACT_ID = re.compile(r"[a-f0-9]{32}")
ARTIFACT_HASH = re.compile(r"[a-f0-9]{64}")
FLAGGED_TEXT = re.compile(
    rb"(?i)(?:sk-[a-z0-9_-]{16,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|bearer +[a-z0-9._~-]{20,}|"
    rb'["\x27](?:access_token|refresh_token|id_token|client_secret|api_key|password)["\x27]'
    rb'\s*:\s*["\x27][a-z0-9!@#$%&*._~+/\-=]{8,}|'
    rb'"(?:role|type)"\s*:\s*"(?:system|developer|session_meta|turn_context)")'
)


class AttachmentError(ReportError):
    """An attachment rejection with a safe reason and optional declared size."""

    def __init__(self, code, size=None):
        super().__init__(ARTIFACT_ERRORS[code])
        self.code = code
        self.size = size


def attachment_limit():
    value = os.environ.get(ATTACHMENT_LIMIT_ENV)
    if value is None:
        return TELEGRAM_CLOUD_UPLOAD_MAX
    if not re.fullmatch(r"[0-9]{1,8}", value) or not 1 <= int(value) <= TELEGRAM_CLOUD_UPLOAD_MAX:
        raise AttachmentError("storage")
    return int(value)


def owner_document_limit():
    return min(attachment_limit(), TELEGRAM_CLOUD_DOWNLOAD_MAX)


def _secret_bytes(data):
    if contains_telegram_token(data) or FLAGGED_TEXT.search(data):
        raise AttachmentError("secret")


def _artifact_path(value, *, archive=False):
    if not isinstance(value, str) or any(
        unicodedata.category(character) in {"Cc", "Cf", "Cs"} for character in value
    ):
        raise AttachmentError("path")
    try:
        # The generated inventory is legal evidence inside a checked ZIP.
        if archive and value == export_handover.INVENTORY_NAME:
            return PurePosixPath(value)
        path = export_handover._safe_relative_path(value)
    except export_handover.ExportError:
        raise AttachmentError("path") from None
    if (any(":" in part or part in SENSITIVE_COMPONENTS
            or part.startswith(("rollout-", "session-"))
            or part.endswith((" ", ".")) for part in map(str.casefold, path.parts))
            or len(path.name.encode("utf-8")) > 180
            or len(value.encode("utf-8")) > 1024):
        raise AttachmentError("path")
    _secret_bytes(value.encode("utf-8"))
    return path


def _content_type(name):
    content_type = ATTACHMENT_TYPES.get(PurePosixPath(name).suffix.casefold())
    if content_type is None:
        raise AttachmentError("type")
    return content_type


@contextlib.contextmanager
def _owned_directory(root, parts, *, create=False):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(_validate_root(root), flags)
    try:
        if os.fstat(fd).st_uid != os.geteuid():
            raise AttachmentError("path")
        for index, part in enumerate(parts):
            staging_component = create and index >= len(parts) - 2
            if staging_component:
                try:
                    os.mkdir(part, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
            info = os.fstat(fd)
            if info.st_uid != os.geteuid() or (staging_component and info.st_mode & 0o077):
                raise AttachmentError("path")
        yield fd
    finally:
        os.close(fd)


def _read_owned_file(directory, filename, maximum):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    descriptor = os.open(filename, flags, dir_fd=directory)
    with os.fdopen(descriptor, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1:
            raise AttachmentError("path")
        if info.st_size > maximum:
            raise AttachmentError("size", info.st_size)
        data = handle.read(maximum + 1)
        if len(data) > maximum:
            raise AttachmentError("size", len(data))
        after = os.fstat(handle.fileno())
        if (after.st_mtime_ns, after.st_size) != (info.st_mtime_ns, info.st_size):
            raise AttachmentError("storage")
    return data


def _decode_text(data):
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise AttachmentError("content") from None
    if not text.strip() or re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", text):
        raise AttachmentError("content")
    return text


def _inflate(data, maximum=MAX_ARCHIVE_EXPANDED, *, window_bits=zlib.MAX_WBITS):
    try:
        decoder = zlib.decompressobj(window_bits)
        decoded = decoder.decompress(data, maximum + 1)
        if len(decoded) > maximum or not decoder.eof or decoder.unused_data:
            raise AttachmentError("content")
    except zlib.error:
        raise AttachmentError("content") from None
    return decoded


def _png_metadata(data):
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        raise AttachmentError("content")
    at = 8
    seen_image = False
    while at + 12 <= len(data):
        length, kind = struct.unpack_from(">I4s", data, at)
        end = at + 8 + length
        if end + 4 > len(data) or (at == 8 and (kind != b"IHDR" or length != 13)):
            break
        if zlib.crc32(data[at + 4:end]) != struct.unpack_from(">I", data, end)[0]:
            break
        if kind == b"IDAT":
            seen_image = True
        if kind in {b"zTXt", b"iCCP"}:
            _, separator, body = data[at + 8:end].partition(b"\0")
            if not separator or not body.startswith(b"\0"):
                raise AttachmentError("content")
            yield _inflate(body[1:], 1024 * 1024)
        if kind == b"iTXt":
            _, separator, body = data[at + 8:end].partition(b"\0")
            if not separator or len(body) < 2 or body[:2] not in {b"\0\0", b"\1\0"}:
                raise AttachmentError("content")
            if body[0] == 1:
                chunks = body[2:].split(b"\0", 2)
                if len(chunks) != 3:
                    raise AttachmentError("content")
                yield _inflate(chunks[2], 1024 * 1024)
        if kind == b"IEND" and length == 0 and end + 4 == len(data) and seen_image:
            return
        at = end + 4
    raise AttachmentError("content")


def _pdf_metadata(data):
    if not re.match(rb"%PDF-[12]\.\d[\r\n]", data) or not data.rstrip().endswith(b"%%EOF"):
        raise AttachmentError("content")
    active = re.compile(
        rb"/(?:javascript|js|aa|openaction|launch|embeddedfiles?|richmedia|acroform|"
        rb"xfa|encrypt|submitform|importdata|gotor|gotoe)(?=[\s/\[\]<>()%]|$)", re.I
    )
    decode_names = re.compile(rb"#([a-fA-F0-9]{2})")

    def check_names(value):
        names = decode_names.sub(lambda match: bytes([int(match[1], 16)]), value)
        if active.search(names):
            raise AttachmentError("content")
        return names

    check_names(data)
    # Flate is the usual object/content encoding for printed handover PDFs.
    # Reject undeclared/unsupported stream filters rather than trust a raw scan.
    total, at, stream_count = 0, 0, 0
    stream_pattern = re.compile(rb"\bstream(?:\r\n|\r|\n)")
    while stream := stream_pattern.search(data, at):
        stream_count += 1
        if stream_count > MAX_ARCHIVE_MEMBERS:
            raise AttachmentError("content")
        obj_from = data.rfind(b" obj", 0, stream.start())
        if obj_from < at:
            raise AttachmentError("content")
        dictionary = check_names(data[obj_from:stream.start()])
        if re.search(rb"/F(?:Filter|DecodeParms)?(?=[\s/\[\]<>()%]|$)", dictionary):
            raise AttachmentError("content")
        start = stream.end()
        length = re.search(rb"/Length\s+(\d{1,10})(?!\d)\s*(?:(\d+)\s+R)?", dictionary)
        end = data.find(b"endstream", start + int(length[1]) if length and not length[2] else start)
        if end < 0:
            raise AttachmentError("content")
        at = end + len(b"endstream")
        match = re.search(rb"/Filter\s*(?:\[\s*)?/([A-Za-z0-9]+)", dictionary)
        if b"/Filter" not in dictionary:
            continue
        if match is None or match[1] not in {b"FlateDecode", b"DCTDecode"}:
            raise AttachmentError("content")
        if re.search(rb"/Filter\s*\[[^]]*/[A-Za-z0-9]+[^]]*/", dictionary):
            raise AttachmentError("content")
        if length and not length[2]:
            boundary = start + int(length[1])
            if data[boundary:end] not in {b"", b"\n", b"\r", b"\r\n"}:
                raise AttachmentError("content")
            compressed = data[start:boundary]
        else:
            compressed = data[start:end].removesuffix(b"\n").removesuffix(b"\r")
        if match[1] == b"DCTDecode":
            if not compressed.startswith(b"\xff\xd8") or not compressed.endswith(b"\xff\xd9"):
                raise AttachmentError("content")
            continue
        expanded = _inflate(compressed, MAX_ARCHIVE_EXPANDED - total)
        total += len(expanded)
        check_names(expanded)
        yield expanded


def _checked_content(name, data):
    suffix = PurePosixPath(name).suffix.casefold()
    _secret_bytes(data)
    if suffix in {".md", ".txt"}:
        _decode_text(data)
    elif suffix == ".json":
        try:
            document = json.loads(_decode_text(data))
        except (ValueError, RecursionError):
            raise AttachmentError("content") from None
        if not isinstance(document, (list, dict)):
            raise AttachmentError("content")
        # Re-encode JSON escapes before scanning for authentication/session markers.
        try:
            _secret_bytes(json.dumps(document, ensure_ascii=False).encode("utf-8"))
        except (UnicodeError, RecursionError):
            raise AttachmentError("content") from None
    elif suffix == ".sha256":
        text = _decode_text(data).strip()
        match = re.fullmatch(r"([a-fA-F0-9]{64})(?: [ *]([^\n]+))?", text)
        if not match:
            raise AttachmentError("content")
        if match[2] and _artifact_path(match[2]).as_posix() != PurePosixPath(match[2]).name:
            raise AttachmentError("content")
    elif suffix == ".pdf":
        yield from _pdf_metadata(data)
    elif suffix == ".png":
        yield from _png_metadata(data)
    elif suffix in {".jpg", ".jpeg"}:
        if not data.startswith(b"\xff\xd8\xff") or not data.endswith(b"\xff\xd9"):
            raise AttachmentError("content")
    elif suffix == ".webp":
        if (len(data) < 20 or data[:4] != b"RIFF" or data[8:12] != b"WEBP"
                or data[12:16] not in {b"VP8 ", b"VP8L", b"VP8X"}
                or int.from_bytes(data[4:8], "little") + 8 != len(data)):
            raise AttachmentError("content")


def _archive_members(data, member_limit):
    if not data.startswith(b"PK\x03\x04"):
        raise AttachmentError("archive")
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            members = archive.infolist()
            if not members or len(members) > MAX_ARCHIVE_MEMBERS:
                raise AttachmentError("archive")
            seen = {}
            total = 0
            for member in members:
                original = member.orig_filename
                is_directory = member.is_dir()
                relative = _artifact_path(original.removesuffix("/") if is_directory else original, archive=True)
                key = unicodedata.normalize("NFC", relative.as_posix()).casefold()
                kind = stat.S_IFMT(member.external_attr >> 16)
                total += member.file_size
                if (key in seen or kind not in {0, stat.S_IFDIR if is_directory else stat.S_IFREG}
                        or member.flag_bits & 1 or member.compress_type not in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}
                        or total > MAX_ARCHIVE_EXPANDED or member.file_size > member_limit
                        or (member.file_size >= 1024 * 1024 and member.file_size > member.compress_size * 250)):
                    raise AttachmentError("archive")
                seen[key] = is_directory
                if is_directory:
                    if member.file_size:
                        raise AttachmentError("archive")
                    continue
                if relative.suffix.casefold() not in ATTACHMENT_TYPES or relative.suffix.casefold() == ".zip":
                    raise AttachmentError("archive")
                # Verify the local header and overlapping ranges using ZipFile,
                # then check the full stream independently. ZipExtFile can stop
                # at the declared size even if the stream contains extra bytes.
                with archive.open(member):
                    offset = member.header_offset
                    filename_size, extra_size = struct.unpack_from("<HH", data, offset + 26)
                    start = offset + 30 + filename_size + extra_size
                    payload = data[start:start + member.compress_size]
                    if member.compress_type == zipfile.ZIP_DEFLATED:
                        expanded = _inflate(payload, member.file_size, window_bits=-zlib.MAX_WBITS)
                    else:
                        expanded = payload
                    if len(expanded) != member.file_size or zlib.crc32(expanded) != member.CRC:
                        raise AttachmentError("archive")
                yield relative.name, expanded
            for entry in seen:
                if any(seen.get(parent.as_posix()) is False for parent in PurePosixPath(entry).parents):
                    raise AttachmentError("archive")
    except (OSError, RuntimeError, ValueError, zipfile.BadZipFile, NotImplementedError, struct.error):
        raise AttachmentError("archive") from None


def _scan_artifact(root, staging, name, data, limit):
    with tempfile.TemporaryDirectory(prefix=".scan-", dir=staging) as directory:
        scan = []
        scanned_bytes = 0

        def add(contents):
            nonlocal scanned_bytes
            _secret_bytes(contents)
            scanned_bytes += len(contents)
            if scanned_bytes > MAX_ARCHIVE_EXPANDED + limit or len(scan) >= MAX_ARCHIVE_MEMBERS * 2:
                raise AttachmentError("content")
            path = Path(directory) / str(len(scan))
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(contents)
            scan.append(path)

        add(data)
        if name.casefold().endswith(".zip"):
            for filename, expanded in _archive_members(data, limit):
                add(expanded)
                for content in _checked_content(filename, expanded):
                    add(content)
        else:
            for content in _checked_content(name, data):
                add(content)
        try:
            export_handover._scan_staged_files(root, scan)
        except export_handover.ExportError:
            raise AttachmentError("secret") from None


def _export_metadata(notice_id, order):
    if not isinstance(notice_id, str) or not ARTIFACT_ID.fullmatch(notice_id) or (
        type(order) is not int or not 1 <= order <= 2 ** 31 - 1
    ):
        raise AttachmentError("storage")
    return {"notice_id": notice_id, "order": order}


def _attachment_parts(project, notice_id):
    return ("PROJECTS", _validate_identifier(project), "events", "telegram-artifacts", notice_id)


def _write_owned_file(directory, name, data):
    temporary = f".snapshot-{secrets.token_hex(12)}"
    descriptor = os.open(temporary, os.O_WRONLY | os.O_NOFOLLOW | os.O_CREAT | os.O_EXCL,
                         0o600, dir_fd=directory)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, name, src_dir_fd=directory, dst_dir_fd=directory)
        os.fsync(directory)
    finally:
        try:
            os.unlink(temporary, dir_fd=directory)
        except FileNotFoundError:
            pass


def _attachment_allowlist(root, project):
    try:
        with _owned_directory(root, ("PROJECTS", project, "reports")) as directory:
            document = json.loads(_read_owned_file(directory, ALLOWLIST_NAME, MAX_ALLOWLIST_BYTES))
    except (UnicodeError, ValueError, OSError, AttachmentError):
        raise AttachmentError("allowlist") from None
    if (not isinstance(document, dict) or type(document.get("schema_version")) is not int
            or document["schema_version"] != 1
            or not isinstance(document.get("paths"), list)):
        raise AttachmentError("allowlist")
    result = {}
    for entry in document["paths"]:
        try:
            path = _artifact_path(entry).as_posix()
        except AttachmentError:
            continue
        if path in result:
            raise AttachmentError("allowlist")
        result[path] = ""
    descriptions = document.get("descriptions", {})
    if not isinstance(descriptions, dict):
        raise AttachmentError("allowlist")
    for path, description in descriptions.items():
        if path not in result:
            continue
        if not isinstance(description, str) or len(description) > 250:
            raise AttachmentError("allowlist")
        if any(unicodedata.category(character) in {"Cc", "Cf", "Cs"} for character in description):
            raise AttachmentError("allowlist")
        _secret_bytes(description.encode("utf-8"))
        result[path] = description
    return result


def prepare_attachments(root, project, notice_id, paths):
    """Pin approved bytes and return ordered safe metadata, including rejections."""
    if not isinstance(paths, (list, tuple)):
        raise AttachmentError("storage")
    if not paths:
        return []
    _export_metadata(notice_id, 1)
    project = _validate_identifier(project)
    root = _validate_root(root)
    result = []
    seen = set()
    try:
        allowlist = _attachment_allowlist(root, project)
    except AttachmentError:
        allowlist = {}
    for order, value in enumerate(paths, 1):
        metadata = dict(_export_metadata(notice_id, order), filename="Tệp đính kèm")
        try:
            relative = _artifact_path(value)
            metadata["filename"] = relative.name
            metadata["content_type"] = _content_type(relative.name)
            if relative in seen:
                raise AttachmentError("duplicate")
            seen.add(relative)
            if relative.as_posix() not in allowlist:
                raise AttachmentError("allowlist")
            description = allowlist[relative.as_posix()]
            if description:
                metadata["description"] = description
            limit = attachment_limit()
            try:
                with _owned_directory(root, ("PROJECTS", project, "reports", *relative.parts[:-1])) as source:
                    data = _read_owned_file(source, relative.name, limit)
            except FileNotFoundError:
                raise AttachmentError("missing") from None
            except OSError:
                raise AttachmentError("path") from None
            metadata["bytes"] = len(data)
            parts = _attachment_parts(project, notice_id)
            with _owned_directory(root, parts, create=True) as staging:
                _scan_artifact(root, root.joinpath(*parts), relative.name, data, limit)
                _write_owned_file(staging, f"{order:03d}.bin", data)
            metadata.update(status="READY", sha256=hashlib.sha256(data).hexdigest())
        except AttachmentError as error:
            metadata.update(status="REJECTED", reason=str(error), reason_code=error.code)
            if error.size is not None:
                metadata["bytes"] = error.size
        except (OSError, ReportError, ValueError, OverflowError, RecursionError):
            metadata.update(status="REJECTED", reason=ARTIFACT_ERRORS["storage"], reason_code="storage")
        result.append(metadata)
    return result


def _attachment_file(project, metadata):
    try:
        parts = _export_metadata(metadata.get("notice_id"), metadata.get("order"))
        if metadata.get("status") != "READY":
            raise AttachmentError("storage")
        expected_name = _artifact_path(metadata.get("filename"))
        if len(expected_name.parts) != 1 or _content_type(expected_name.name) != metadata.get("content_type"):
            raise AttachmentError("storage")
        return _attachment_parts(project, parts["notice_id"]), f'{parts["order"]:03d}.bin'
    except (AttributeError, ReportError):
        raise AttachmentError("storage") from None


def _read_snapshot(root, directory, name, metadata, ceiling):
    size, expected = metadata.get("bytes"), metadata.get("sha256")
    if (type(size) is not int or not 0 < size <= ceiling
            or not isinstance(expected, str) or not ARTIFACT_HASH.fullmatch(expected)):
        raise AttachmentError("storage")
    try:
        with _owned_directory(root, directory) as fd:
            data = _read_owned_file(fd, name, size)
    except (OSError, ReportError):
        raise AttachmentError("storage") from None
    if len(data) != size or hashlib.sha256(data).hexdigest() != expected:
        raise AttachmentError("storage")
    return data


def attachment_document(root, project, metadata):
    """Read the exact approved bytes named by notice and attachment order."""
    directory, name = _attachment_file(project, metadata)
    return metadata["filename"], _read_snapshot(root, directory, name, metadata, TELEGRAM_CLOUD_UPLOAD_MAX)


def release_attachment(root, project, metadata):
    """Drop pinned bytes only after the caller durably reconciles delivery."""
    directory, name = _attachment_file(project, metadata)
    try:
        with _owned_directory(root, directory) as fd:
            os.unlink(name, dir_fd=fd)
            os.fsync(fd)
    except FileNotFoundError:
        pass
    except OSError:
        raise AttachmentError("storage") from None


def _owner_document_path(project, update_id, filename):
    if type(update_id) is not int or not 0 <= update_id <= 2 ** 63 - 1:
        raise AttachmentError("path")
    name = _artifact_path(filename)
    if len(name.parts) != 1:
        raise AttachmentError("path")
    return ("PROJECTS", _validate_identifier(project), "events", "telegram-incoming", f"tg-{update_id}"), name.name


def store_owner_document(root, project, update_id, filename, data):
    """Validate one authenticated Owner file before exposing it to a BOSS."""
    directory, name = _owner_document_path(project, update_id, filename)
    content_type = _content_type(name)
    limit = owner_document_limit()
    if not isinstance(data, bytes) or not data:
        raise AttachmentError("content")
    if len(data) > limit:
        raise AttachmentError("size", len(data))
    root = _validate_root(root)
    metadata = {"filename": name, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                "content_type": content_type, "relative_path": "/".join((*directory, name))}
    try:
        with _owned_directory(root, directory, create=True) as fd:
            # A retried update can reuse the original bytes, never replace them.
            try:
                existing = _read_owned_file(fd, name, limit)
            except FileNotFoundError:
                existing = None
            if existing is not None:
                if metadata["sha256"] != hashlib.sha256(existing).hexdigest():
                    raise AttachmentError("storage")
                return metadata
            _scan_artifact(root, root.joinpath(*directory), name, data, limit)
            _write_owned_file(fd, name, data)
    except OSError:
        raise AttachmentError("storage") from None
    return metadata


def validate_owner_document(root, project, update_id, metadata):
    """Validate the exact staged Owner file for a durable inbox event."""
    if not isinstance(metadata, dict):
        raise AttachmentError("path")
    directory, name = _owner_document_path(project, update_id, metadata.get("filename"))
    if (metadata.get("relative_path") != "/".join((*directory, name))
            or _content_type(name) != metadata.get("content_type")):
        raise AttachmentError("path")
    _read_snapshot(root, directory, name, metadata, TELEGRAM_CLOUD_DOWNLOAD_MAX)
    keys = ("filename", "bytes", "sha256", "content_type", "relative_path")
    return {key: metadata[key] for key in keys}
