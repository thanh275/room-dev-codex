#!/usr/bin/env python3
"""Create a repeatable, allowlisted handover ZIP with an integrity checksum."""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile


PACKAGE_ROOT = Path(__file__).resolve().parents[1]
CREDENTIAL_HELPER = Path(__file__).resolve().with_name("deepseek_credential.py")
INVENTORY_NAME = "HANDOVER_INVENTORY.json"
ALLOWED_CATEGORIES = {
    "source_templates",
    "build_protocol",
    "selected_reports",
    "package_manifests",
    "verification_evidence",
}
BLOCKED_COMPONENTS = {
    ".aws",
    ".cache",
    ".codex",
    ".git",
    ".ssh",
    ".venv",
    "__pycache__",
    "auth.json",
    "credentials.json",
    "exports",
    "key.txt",
    "telegram_token.txt",
    "node_modules",
    "private",
    "runtime",
    "venv",
    "workers",
}
DEFAULT_NAME = "ROOM_DEV_CODEX_HANDOVER"


class ExportError(Exception):
    """A safe export error that never includes credential values."""


def _safe_relative_path(value):
    if not isinstance(value, str) or not value or "\\" in value:
        raise ExportError("Allowlist paths must be non-empty POSIX relative paths.")
    path = PurePosixPath(value)
    if path.is_absolute() or str(path) != value:
        raise ExportError("Allowlist paths must be normalized relative paths.")
    parts = value.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise ExportError("Allowlist paths cannot contain empty, dot, or parent components.")
    lowered = [part.casefold() for part in parts]
    for part in lowered:
        if (
            part in BLOCKED_COMPONENTS
            or part.startswith(".env")
            or part.endswith(".key")
            or part.endswith(".pem")
        ):
            raise ExportError("The allowlist contains a blocked credential, runtime, or private path.")
    if parts[-1] == INVENTORY_NAME:
        raise ExportError("The generated inventory filename is reserved.")
    return path


def _validate_entry(entry, default_category):
    if not isinstance(entry, dict):
        raise ExportError("Every allowlist entry must be an object.")
    path = _safe_relative_path(entry.get("path"))
    category = entry.get("category", default_category)
    if category not in ALLOWED_CATEGORIES:
        raise ExportError("Every allowlist entry must use a supported category.")
    required = entry.get("required", False)
    required_at_boss = entry.get("required_at_boss", False)
    if not isinstance(required, bool) or not isinstance(required_at_boss, bool):
        raise ExportError("Allowlist required flags must be booleans.")
    return {
        "path": path,
        "category": category,
        "required": required,
        "required_at_boss": required_at_boss,
    }


def load_allowlist(config_path):
    try:
        with config_path.open("r", encoding="utf-8") as handle:
            config = json.load(handle)
    except (OSError, UnicodeError, json.JSONDecodeError):
        raise ExportError("Cannot read the handover allowlist.") from None
    if not isinstance(config, dict) or config.get("schema_version") != 1:
        raise ExportError("The handover allowlist schema_version must be 1.")
    raw_entries = config.get("allowlist")
    raw_logs = config.get("room_logs", [])
    if not isinstance(raw_entries, list) or not isinstance(raw_logs, list):
        raise ExportError("The handover allowlist and room_logs settings must be arrays.")
    entries = [_validate_entry(item, "selected_reports") for item in raw_entries]
    logs = [_validate_entry(item, "verification_evidence") for item in raw_logs]
    for item in entries:
        relative = item["path"].as_posix().casefold()
        if (relative.split("/")[0] in {"projects", "tasks", ".playwright-mcp"}
                or relative.startswith("config/codex/")
                or relative in {"state.json", ".credential-salt", "lab-inventory.json"}):
            raise ExportError("Local room data cannot be archived.")
    for item in logs:
        if item["path"].parts[0].casefold() != "tasks":
            raise ExportError("Room logs must be explicitly listed paths under tasks/.")
    seen = set()
    for item in entries + logs:
        key = item["path"].as_posix().casefold()
        if key in seen:
            raise ExportError("The handover allowlist contains duplicate paths.")
        seen.add(key)
    return entries, logs


def _lstat_without_symlinks(root, relative_path):
    current = root
    for index, part in enumerate(relative_path.parts):
        current = current / part
        try:
            info = os.lstat(current)
        except FileNotFoundError:
            return None
        except OSError:
            raise ExportError("Cannot inspect an allowlisted source path.") from None
        if stat.S_ISLNK(info.st_mode):
            raise ExportError("Symlinks are not allowed in handover sources.")
        if index < len(relative_path.parts) - 1 and not stat.S_ISDIR(info.st_mode):
            return None
    return current


def _copy_regular_file(source, destination):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = None
    try:
        fd = os.open(str(source), flags)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ExportError("Every allowlisted source must be a regular file.")
        normalized_mode = 0o755 if stat.S_IMODE(info.st_mode) & 0o111 else 0o644
        destination.parent.mkdir(parents=True, exist_ok=True)
        with os.fdopen(fd, "rb") as input_handle:
            fd = None
            with destination.open("xb") as output_handle:
                os.fchmod(output_handle.fileno(), normalized_mode)
                shutil.copyfileobj(input_handle, output_handle, length=1024 * 1024)
        return normalized_mode
    except ExportError:
        raise
    except OSError:
        raise ExportError("Cannot stage an allowlisted source file.") from None
    finally:
        if fd is not None:
            os.close(fd)


def _sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _check_source_bundle(stage_dir, files):
    """Refuse incomplete controller bundles, including deferred imports."""
    if PurePosixPath("scripts/devroom.py") not in files:
        return  # A separately approved documentation-only export.
    needed = {
        "config/room.json", "config/templates/boss.toml", "config/templates/worker.toml",
        "config/guest-worker-policy.json", "config/guest-worker-capabilities.json",
        "scripts/launch_boss.py", "scripts/deepseek_credential.py", "scripts/devroom_scheduler_menu.py",
        "launchers/PHONG_DEV_SCHEDULER.command", "requirements-devroom.txt",
        "templates/task.json", "templates/result.json", "templates/WORKER_PROMPT.md",
    }
    for path in files:
        if path.suffix != ".py" or path.parts[0] not in {"scripts", "tests"}:
            continue
        try:
            tree = ast.parse((stage_dir / path).read_bytes(), filename=str(path))
        except (SyntaxError, ValueError) as exc:
            raise ExportError("Cannot parse a Python source in the handover.") from exc
        for item in ast.walk(tree):
            if isinstance(item, ast.Import):
                modules = [alias.name for alias in item.names]
            elif isinstance(item, ast.ImportFrom) and item.module:
                modules = [item.module]
            else:
                continue
            for module in modules:
                name = module.split(".")[0]
                if name.startswith("devroom") or name in {"deepseek_credential", "launch_boss", "export_handover"}:
                    needed.add(f"scripts/{name}.py")
                elif name.startswith("test_") and path.parts[0] == "tests":
                    needed.add(f"tests/{name}.py")
    missing = needed.difference(path.as_posix() for path in files)
    if missing:
        raise ExportError("Missing controller dependencies: " + ", ".join(sorted(missing)))


def _write_inventory(stage_dir, staged_files):
    records = []
    for relative, metadata in sorted(staged_files.items()):
        staged_path = stage_dir / relative
        data_size = staged_path.stat().st_size
        records.append(
            {
                "path": relative.as_posix(),
                "category": metadata["category"],
                "mode": format(metadata["mode"], "04o"),
                "bytes": data_size,
                "sha256": _sha256_file(staged_path),
            }
        )
    inventory = {
        "schema_version": 1,
        "inventory_file": INVENTORY_NAME,
        "files": records,
    }
    inventory_bytes = (json.dumps(inventory, indent=2, sort_keys=True) + "\n").encode("utf-8")
    (stage_dir / INVENTORY_NAME).write_bytes(inventory_bytes)
    return inventory


def _scan_staged_files(root, scan_paths):
    if not CREDENTIAL_HELPER.is_file() or CREDENTIAL_HELPER.is_symlink():
        raise ExportError("The credential scanner helper is unavailable.")
    command = [
        sys.executable,
        str(CREDENTIAL_HELPER),
        "--root",
        str(root),
    ]
    for path in sorted(scan_paths):
        command.extend(["--scan-file", str(path)])
    completed = subprocess.run(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if completed.returncode != 0:
        raise ExportError("Credential scan did not pass; the archive was not written.")
    from devroom_telegram_api import contains_telegram_token

    for path in scan_paths:
        tail = b""
        with Path(path).open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                data = tail + chunk
                if contains_telegram_token(data):
                    raise ExportError("Telegram credential pattern detected in staged content.")
                tail = data[-128:]


def _zip_info(name, mode):
    info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
    info.compress_type = zipfile.ZIP_DEFLATED
    info.create_system = 3
    info.external_attr = (stat.S_IFREG | mode) << 16
    return info


def _build_archive(archive_path, stage_dir, staged_files):
    members = sorted([*(relative.as_posix() for relative in staged_files), INVENTORY_NAME])
    with zipfile.ZipFile(
        archive_path,
        mode="x",
        compression=zipfile.ZIP_DEFLATED,
        compresslevel=9,
    ) as archive:
        for member in members:
            if member == INVENTORY_NAME:
                mode = 0o644
            else:
                mode = staged_files[PurePosixPath(member)]["mode"]
            archive.writestr(_zip_info(member, mode), (stage_dir / member).read_bytes())
    with zipfile.ZipFile(archive_path, mode="r") as archive:
        if archive.testzip() is not None:
            raise ExportError("Archive integrity verification failed.")
        if archive.namelist() != members:
            raise ExportError("Archive inventory does not match the staged allowlist.")


def _atomic_write_text(path, text):
    fd, temporary_name = tempfile.mkstemp(prefix=".handover-sha-", dir=path.parent)
    temporary_path = Path(temporary_name)
    try:
        with os.fdopen(fd, "w", encoding="ascii") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary_path, path)
    finally:
        if temporary_path.exists():
            temporary_path.unlink()


def create_handover(
    root,
    config_path,
    output_dir,
    name=DEFAULT_NAME,
    require_reviewed_evidence=False,
):
    root = Path(root).expanduser().absolute()
    if root.is_symlink() or not root.is_dir():
        raise ExportError("The room root must be an existing directory, not a symlink.")
    config_path = Path(config_path).expanduser().absolute()
    if config_path.is_symlink() or not config_path.is_file():
        raise ExportError("The handover allowlist must be a regular file, not a symlink.")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", name or ""):
        raise ExportError("The archive name must contain only letters, digits, dots, dashes, and underscores.")
    output_dir = Path(output_dir).expanduser().absolute()
    try:
        output_dir.mkdir(parents=True, exist_ok=True)
    except OSError:
        raise ExportError("Cannot create the handover output directory.") from None
    if output_dir.is_symlink() or not output_dir.is_dir():
        raise ExportError("The handover output path must be a directory, not a symlink.")

    entries, logs = load_allowlist(config_path)
    target_zip = output_dir / (name + ".zip")
    target_checksum = output_dir / (name + ".zip.sha256")
    staged_files = {}
    missing_required = []
    with tempfile.TemporaryDirectory(prefix=".handover-", dir=output_dir) as temporary:
        working_dir = Path(temporary)
        stage_dir = working_dir / "stage"
        stage_dir.mkdir()
        scan_only_dir = working_dir / "scan-only"
        scan_only_dir.mkdir()
        scan_only_paths = []
        for item in entries:
            relative = item["path"]
            source = _lstat_without_symlinks(root, relative)
            if source is None:
                if item["required"] or (require_reviewed_evidence and item["required_at_boss"]):
                    missing_required.append(item["path"].as_posix())
                continue
            if not stat.S_ISREG(os.lstat(source).st_mode):
                raise ExportError("Every allowlisted source must be a regular file.")
            if target_zip.is_relative_to(root) and source == target_zip:
                raise ExportError("The output archive cannot include itself.")
            if target_checksum.is_relative_to(root) and source == target_checksum:
                raise ExportError("The output checksum cannot include itself.")
            mode = _copy_regular_file(source, stage_dir / relative)
            metadata = dict(item)
            metadata["mode"] = mode
            staged_files[relative] = metadata
        for item in logs:
            relative = item["path"]
            source = _lstat_without_symlinks(root, relative)
            if source is None:
                if item["required"]:
                    missing_required.append(item["path"].as_posix())
                continue
            if not stat.S_ISREG(os.lstat(source).st_mode):
                raise ExportError("Every scan-only room log must be a regular file.")
            scan_only_path = scan_only_dir / relative
            _copy_regular_file(source, scan_only_path)
            scan_only_paths.append(scan_only_path)
        if missing_required:
            raise ExportError("One or more required handover sources are missing.")

        _check_source_bundle(stage_dir, staged_files)
        inventory = _write_inventory(stage_dir, staged_files)
        scan_paths = [stage_dir / relative for relative in staged_files]
        scan_paths.append(stage_dir / INVENTORY_NAME)
        scan_paths.extend(scan_only_paths)
        _scan_staged_files(root, scan_paths)
        temporary_archive = working_dir / "handover.zip"
        _build_archive(temporary_archive, stage_dir, staged_files)
        archive_sha256 = _sha256_file(temporary_archive)
        os.replace(temporary_archive, target_zip)
        _atomic_write_text(target_checksum, archive_sha256 + "  " + target_zip.name + "\n")

    return {
        "status": "OK",
        "archive": str(target_zip),
        "sha256": archive_sha256,
        "member_count": len(staged_files) + 1,
        "listed_files": len(inventory["files"]),
        "scan_only_files": len(scan_only_paths),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=(
            "Build a deterministic handover ZIP from an explicit allowlist, scan staged bytes "
            "for credentials, verify ZIP integrity, and write a SHA-256 file."
        )
    )
    parser.add_argument("--root", type=Path, default=PACKAGE_ROOT, help="Room root (default: repository root).")
    parser.add_argument(
        "--config",
        type=Path,
        help="Allowlist JSON (default: ROOT/config/handover-allowlist.json).",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        help="Directory for the ZIP and checksum (default: ROOT/reports).",
    )
    parser.add_argument(
        "--require-reviewed-evidence",
        action="store_true",
        help="Require allowlist entries marked required_at_boss, intended for BOSS packaging checks.",
    )
    parser.add_argument("--name", default=DEFAULT_NAME, help=f"Archive basename (default: {DEFAULT_NAME}).")
    args = parser.parse_args(argv)
    root = args.root.expanduser().absolute()
    config_path = args.config or (root / "config" / "handover-allowlist.json")
    output_dir = args.output_dir or (root / "reports")
    try:
        summary = create_handover(
            root,
            config_path,
            output_dir,
            args.name,
            require_reviewed_evidence=args.require_reviewed_evidence,
        )
    except ExportError as exc:
        print("Handover export: " + str(exc), file=sys.stderr)
        return 2
    except OSError:
        print("Handover export: operation failed without writing credential details.", file=sys.stderr)
        return 2
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
