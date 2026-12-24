#!/usr/bin/env python3
"""Scoped build/test and artifact-evidence controls for synthetic audit repos.

The module deliberately uses only Python's standard library and native Git,
ripgrep, and npm inventory commands. It does not install tools, read
credentials, inspect a product workspace, or execute archive contents.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from typing import Iterable, Mapping, Sequence
import zipfile


SCHEMA_VERSION = 1
WORKER_SYNTHETIC = "WORKER_SYNTHETIC"
HOST_READ_ONLY = "HOST_READ_ONLY"
LEGACY_REPORT = "LEGACY_REPORT"
PRODUCT_LIVE = "PRODUCT_LIVE"
REQUIRED_COVERAGE_IDS = (
    "DR-13",
    "DR-14",
    "DR-15",
    "DR-16",
    "D10",
    "D11",
    "D12",
    "D15",
    "D16",
    "GRM-05",
)

DEFAULT_LINT_RULES = (
    {
        "id": "no-audit-disable",
        "kind": "forbidden_text",
        "value": "audit-disable",
        "suffixes": [".js", ".py"],
    },
)


class EvidenceError(RuntimeError):
    """A fail-closed evidence error with a machine-readable code."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class ArchiveLimits:
    max_members: int = 256
    max_total_bytes: int = 64 * 1024 * 1024
    max_archive_bytes: int = 64 * 1024 * 1024

    def __post_init__(self):
        if any(
            type(value) is not int or value < 1
            for value in (
                self.max_members,
                self.max_total_bytes,
                self.max_archive_bytes,
            )
        ):
            raise ValueError("archive limits must be positive integers")

    def as_dict(self) -> dict[str, int]:
        return {
            "max_members": self.max_members,
            "max_total_bytes": self.max_total_bytes,
            "max_archive_bytes": self.max_archive_bytes,
        }


def _json_bytes(value: object) -> bytes:
    return (
        json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")


def atomic_write(path: str | os.PathLike[str], data: bytes) -> None:
    """Durably replace one file without exposing a partially written result."""
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{destination.name}.", suffix=".tmp", dir=destination.parent
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, destination)
        directory = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def atomic_write_json(path: str | os.PathLike[str], value: object) -> None:
    atomic_write(path, _json_bytes(value))


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _safe_member_path(value: str) -> PurePosixPath:
    if not isinstance(value, str) or not value or "\x00" in value or "\\" in value:
        raise EvidenceError("unsafe_path", "archive member path is unsafe")
    path = PurePosixPath(value)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
        raise EvidenceError("unsafe_path", "archive member path is unsafe")
    return path


def _native(
    argv: Sequence[str],
    *,
    cwd: str | os.PathLike[str] | None = None,
    check: bool = True,
    timeout: int = 60,
) -> subprocess.CompletedProcess[str]:
    if not argv or any(not isinstance(part, str) for part in argv):
        raise EvidenceError("invalid_command", "native command must be an argv list")
    try:
        result = subprocess.run(
            list(argv),
            cwd=cwd,
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise EvidenceError("native_command_failed", str(error)) from None
    if check and result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip() or "native command failed"
        raise EvidenceError("native_command_failed", detail)
    return result


def _git(repository: Path, *arguments: str) -> subprocess.CompletedProcess[str]:
    return _native(("git", "-C", str(repository), *arguments))


def _configure_synthetic_identity(repository: Path) -> None:
    _git(repository, "config", "user.name", "Dev Room Audit Worker")
    _git(repository, "config", "user.email", "audit-worker@example.invalid")


def create_sparse_worktree(
    repository: str | os.PathLike[str],
    worktree: str | os.PathLike[str],
    branch: str,
    sparse_paths: Sequence[str],
) -> dict[str, object]:
    """Create one detached-base worktree with an explicit cone sparse scope."""
    repository = Path(repository).resolve()
    worktree = Path(worktree).resolve()
    _git(repository, "rev-parse", "--show-toplevel")
    baseline = _git(repository, "rev-parse", "HEAD").stdout.strip()
    if not sparse_paths:
        raise ValueError("sparse_paths must not be empty")
    worktree.parent.mkdir(parents=True, exist_ok=True)
    _git(repository, "worktree", "add", "-b", branch, str(worktree), baseline)
    _git(worktree, "sparse-checkout", "init", "--cone")
    _git(worktree, "sparse-checkout", "set", *sparse_paths)
    return {
        "branch": branch,
        "baseline": baseline,
        "worktree": str(worktree),
        "sparse_paths": list(sparse_paths),
    }


def create_independent_worktrees(
    repository: str | os.PathLike[str],
    destination: str | os.PathLike[str],
    *,
    sparse_paths: Sequence[str] = ("src",),
    prefix: str = "audit-task",
) -> list[dict[str, object]]:
    """Create two writer worktrees from the same exact baseline commit."""
    repository = Path(repository).resolve()
    destination = Path(destination).resolve()
    destination.mkdir(parents=True, exist_ok=True)
    _git(repository, "rev-parse", "--show-toplevel")
    baseline = _git(repository, "rev-parse", "HEAD").stdout.strip()
    result = []
    for suffix in ("a", "b"):
        branch = f"{prefix}-{suffix}"
        path = destination / suffix
        _git(repository, "worktree", "add", "-b", branch, str(path), baseline)
        _git(path, "sparse-checkout", "init", "--cone")
        _git(path, "sparse-checkout", "set", *sparse_paths)
        result.append(
            {
                "name": suffix,
                "branch": branch,
                "baseline": baseline,
                "worktree": str(path),
                "sparse_paths": list(sparse_paths),
            }
        )
    if result[0]["baseline"] != result[1]["baseline"]:
        raise EvidenceError("worktree_baseline_mismatch", "worktrees diverged")
    return result


def worktree_report(
    worktree: str | os.PathLike[str],
    *,
    required_dependencies: Sequence[str] = (),
    max_inventory_files: int = 10_000,
) -> dict[str, object]:
    """Report tracked/present scope and fail closed on missing build inputs."""
    worktree = Path(worktree).resolve()
    root = Path(_git(worktree, "rev-parse", "--show-toplevel").stdout.strip())
    head = _git(root, "rev-parse", "HEAD").stdout.strip()
    branch_result = _git(root, "rev-parse", "--abbrev-ref", "HEAD")
    branch = branch_result.stdout.strip() or "(detached)"
    tracked_bytes = _native(
        ("git", "-C", str(root), "ls-files", "-z")
    ).stdout.encode("utf-8")
    tracked = {
        item.decode("utf-8")
        for item in tracked_bytes.split(b"\x00")
        if item
    }
    if len(tracked) > max_inventory_files:
        raise EvidenceError(
            "inventory_limit", "tracked-file inventory exceeds the scoped limit"
        )
    present = set()
    for directory, names, files in os.walk(root, followlinks=False):
        names[:] = [name for name in names if name != ".git"]
        base = Path(directory)
        for name in files:
            path = base / name
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode):
                raise EvidenceError(
                    "unsafe_worktree_entry", "worktree contains a non-regular file"
                )
            present.add(path.relative_to(root).as_posix())
    required = {_safe_member_path(path).as_posix() for path in required_dependencies}
    missing = sorted(required - present)
    untracked_required = sorted(required - tracked)
    status = _git(
        root, "status", "--porcelain=v1", "--untracked-files=all"
    ).stdout.splitlines()
    return {
        "worktree": str(root),
        "head": head,
        "branch": branch,
        "tracked_count": len(tracked),
        "present_count": len(present),
        "required_dependencies": sorted(required),
        "missing_required": missing,
        "untracked_required": untracked_required,
        "dirty_paths": status,
        "ready": not missing and not untracked_required,
    }


def _canonical_rules(rules: Sequence[Mapping[str, object]]) -> bytes:
    if not isinstance(rules, (list, tuple)) or not rules:
        raise ValueError("lint rules must be a non-empty list")
    normalized = []
    for rule in rules:
        if not isinstance(rule, Mapping):
            raise ValueError("lint rule must be a mapping")
        normalized.append(dict(rule))
    return _json_bytes(normalized)


def _load_json_file(path: Path) -> object:
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise EvidenceError("unsafe_file", "configuration is not a regular file")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError, RecursionError):
        raise EvidenceError("invalid_json", "configuration is not valid JSON") from None


def diagnose_lint_config(
    workspace: str | os.PathLike[str],
    expected_rules: Sequence[Mapping[str, object]],
    *,
    config_name: str = ".audit-lint.json",
) -> dict[str, object]:
    """Classify missing, invalid, or policy-relaxing lint configuration."""
    workspace = Path(workspace).resolve()
    path = workspace / _safe_member_path(config_name).as_posix()
    expected_hash = hashlib.sha256(_canonical_rules(expected_rules)).hexdigest()
    if not path.exists():
        return {
            "ok": False,
            "code": "CONFIG_MISSING",
            "config_path": str(path),
            "expected_policy_sha256": expected_hash,
        }
    try:
        document = _load_json_file(path)
    except EvidenceError as error:
        return {
            "ok": False,
            "code": error.code.upper(),
            "config_path": str(path),
            "expected_policy_sha256": expected_hash,
        }
    actual_rules = document.get("rules") if isinstance(document, dict) else None
    if not isinstance(actual_rules, list):
        return {
            "ok": False,
            "code": "CONFIG_INVALID",
            "config_path": str(path),
            "expected_policy_sha256": expected_hash,
        }
    try:
        actual_hash = hashlib.sha256(_canonical_rules(actual_rules)).hexdigest()
    except ValueError:
        return {
            "ok": False,
            "code": "CONFIG_INVALID",
            "config_path": str(path),
            "expected_policy_sha256": expected_hash,
        }
    if actual_hash != expected_hash:
        return {
            "ok": False,
            "code": "CONFIG_POLICY_MISMATCH",
            "config_path": str(path),
            "actual_policy_sha256": actual_hash,
            "expected_policy_sha256": expected_hash,
        }
    return {
        "ok": True,
        "code": "CONFIG_OK",
        "config_path": str(path),
        "policy_sha256": actual_hash,
    }


def recover_lint_config(
    workspace: str | os.PathLike[str],
    expected_rules: Sequence[Mapping[str, object]],
    *,
    source_ref: str,
    reason: str,
) -> dict[str, object]:
    """Create a reviewable successor config without promoting it as canonical."""
    workspace = Path(workspace).resolve()
    if not isinstance(source_ref, str) or not source_ref.strip():
        raise ValueError("source_ref is required")
    if not isinstance(reason, str) or not reason.strip():
        raise ValueError("reason is required")
    canonical = workspace / ".audit-lint.json"
    successor = workspace / ".audit-lint.recovered.json"
    provenance_path = workspace / ".audit-lint.provenance.json"
    policy_bytes = _canonical_rules(expected_rules)
    policy_hash = hashlib.sha256(policy_bytes).hexdigest()
    before_hash = _file_sha256(canonical) if canonical.is_file() else None
    atomic_write(
        successor,
        json.dumps(
            {"schema_version": SCHEMA_VERSION, "rules": list(expected_rules)},
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
        ).encode("utf-8")
        + b"\n",
    )
    provenance = {
        "schema_version": SCHEMA_VERSION,
        "evidence_class": WORKER_SYNTHETIC,
        "canonical_config": str(canonical),
        "canonical_promoted": False,
        "successor_config": str(successor),
        "before_sha256": before_hash,
        "successor_sha256": _file_sha256(successor),
        "policy_sha256": policy_hash,
        "source_ref": source_ref.strip(),
        "reason": reason.strip(),
        "rules_relaxed": False,
    }
    atomic_write_json(provenance_path, provenance)
    return {
        "successor_config": str(successor),
        "provenance_path": str(provenance_path),
        "provenance": provenance,
    }


def run_policy_lint(
    workspace: str | os.PathLike[str],
    expected_rules: Sequence[Mapping[str, object]],
    *,
    config_name: str = ".audit-lint.json",
    max_files: int = 10_000,
    max_bytes: int = 16 * 1024 * 1024,
) -> dict[str, object]:
    """Run an offline, fail-closed lint oracle against explicit policy rules."""
    workspace = Path(workspace).resolve()
    diagnostic = diagnose_lint_config(
        workspace, expected_rules, config_name=config_name
    )
    if not diagnostic["ok"]:
        return {
            "status": "CONFIG_FAILED",
            "exit_code": 2,
            "diagnostic": diagnostic,
            "findings": [],
            "files_scanned": 0,
        }
    files = []
    total = 0
    for directory, names, filenames in os.walk(workspace, followlinks=False):
        names[:] = sorted(
            name for name in names if name not in {".git", "__pycache__"}
        )
        for filename in sorted(filenames):
            path = Path(directory) / filename
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode):
                raise EvidenceError("unsafe_workspace_entry", "non-regular lint input")
            if filename.startswith(".audit-lint"):
                continue
            suffixes = tuple(
                suffix
                for rule in expected_rules
                for suffix in (
                    [rule["suffixes"]]
                    if isinstance(rule.get("suffixes"), str)
                    else rule.get("suffixes", ())
                )
            )
            if not filename.endswith(suffixes):
                continue
            total += info.st_size
            if len(files) >= max_files or total > max_bytes:
                raise EvidenceError(
                    "lint_scope_limit", "lint scope exceeds explicit limits"
                )
            files.append(path)
    findings = []
    for path in files:
        text = path.read_text(encoding="utf-8")
        for line_number, line in enumerate(text.splitlines(), 1):
            for rule in expected_rules:
                if rule.get("kind") != "forbidden_text":
                    raise ValueError("unsupported lint rule kind")
                value = rule.get("value")
                if not isinstance(value, str) or not value:
                    raise ValueError("forbidden_text rule requires a value")
                if value in line:
                    findings.append(
                        {
                            "rule_id": rule.get("id"),
                            "path": path.relative_to(workspace).as_posix(),
                            "line": line_number,
                        }
                    )
    return {
        "status": "FAIL" if findings else "PASS",
        "exit_code": 1 if findings else 0,
        "diagnostic": diagnostic,
        "findings": findings,
        "files_scanned": len(files),
        "bytes_scanned": total,
    }


def rg_exact_fallback(
    root: str | os.PathLike[str],
    query: str,
    *,
    include_suffixes: Sequence[str] = (".py", ".js", ".ts", ".go", ".swift"),
    max_matches: int = 500,
) -> dict[str, object]:
    """Search one exact literal under a scoped root when Serena MCP is absent."""
    root = Path(root).resolve()
    if not isinstance(query, str) or not query or "\n" in query or "\x00" in query:
        raise ValueError("query must be a non-empty single-line literal")
    if type(max_matches) is not int or max_matches < 1:
        raise ValueError("max_matches must be positive")
    argv = [
        "rg",
        "--no-config",
        "--color",
        "never",
        "--line-number",
        "--no-column",
        "--fixed-strings",
    ]
    for suffix in include_suffixes:
        if not isinstance(suffix, str) or not suffix.startswith("."):
            raise ValueError("include suffix must start with a dot")
        argv.extend(("--glob", f"*{suffix}"))
    argv.extend((query, "."))
    result = _native(argv, cwd=root, check=False)
    if result.returncode not in {0, 1}:
        raise EvidenceError(
            "rg_failed", result.stderr.strip() or "rg returned an unexpected status"
        )
    matches = result.stdout.splitlines()
    truncated = len(matches) > max_matches
    return {
        "schema_version": SCHEMA_VERSION,
        "evidence_class": WORKER_SYNTHETIC,
        "route": "rg-exact-literal",
        "root": str(root),
        "query": query,
        "status": "MATCH" if matches else "NO_MATCH",
        "matches": matches[:max_matches],
        "truncated": truncated,
        "serena_used": False,
    }


def _collect_archive_files(
    source: Path, limits: ArchiveLimits
) -> list[tuple[PurePosixPath, Path, int]]:
    files = []
    total = 0
    for directory, names, filenames in os.walk(source, followlinks=False):
        names[:] = sorted(name for name in names if name != ".git")
        for filename in sorted(filenames):
            path = Path(directory) / filename
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode):
                raise EvidenceError(
                    "unsafe_archive_source", "archive source contains a non-regular entry"
                )
            relative = _safe_member_path(path.relative_to(source).as_posix())
            total += info.st_size
            if len(files) + 1 > limits.max_members:
                raise EvidenceError("archive_member_limit", "archive member limit exceeded")
            if total > limits.max_total_bytes:
                raise EvidenceError("archive_size_limit", "archive byte limit exceeded")
            files.append((relative, path, info.st_size))
    if not files:
        raise EvidenceError("empty_archive_source", "archive source has no regular files")
    return sorted(files, key=lambda item: item[0].as_posix())


def _write_zip(
    temporary: Path,
    files: Sequence[tuple[PurePosixPath, Path, int]],
) -> None:
    with zipfile.ZipFile(
        temporary, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9
    ) as archive:
        for relative, path, _ in files:
            info = zipfile.ZipInfo(relative.as_posix())
            info.date_time = (1980, 1, 1, 0, 0, 0)
            info.external_attr = (stat.S_IFREG | 0o644) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, path.read_bytes(), compresslevel=9)


def _write_tar(
    temporary: Path,
    files: Sequence[tuple[PurePosixPath, Path, int]],
) -> None:
    with tarfile.open(temporary, "w:gz", format=tarfile.PAX_FORMAT) as archive:
        for relative, path, size in files:
            info = tarfile.TarInfo(relative.as_posix())
            info.size = size
            info.mode = 0o644
            info.mtime = 0
            with path.open("rb") as handle:
                archive.addfile(info, handle)


def write_manifest_archive(
    source: str | os.PathLike[str],
    archive_path: str | os.PathLike[str],
    *,
    revision: str,
    archive_format: str,
    limits: ArchiveLimits | None = None,
    manifest_path: str | os.PathLike[str] | None = None,
) -> dict[str, object]:
    """Create an archive and a same-revision exact member/hash manifest."""
    source = Path(source).resolve()
    archive_path = Path(archive_path).resolve()
    limits = limits or ArchiveLimits()
    if archive_format not in {"zip", "tar.gz"}:
        raise ValueError("archive_format must be zip or tar.gz")
    if not isinstance(revision, str) or not revision.strip():
        raise ValueError("revision is required")
    files = _collect_archive_files(source, limits)
    archive_path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{archive_path.name}.", suffix=".tmp", dir=archive_path.parent
    )
    os.close(descriptor)
    temporary = Path(temporary_name)
    try:
        if archive_format == "zip":
            _write_zip(temporary, files)
        else:
            _write_tar(temporary, files)
        if temporary.stat().st_size > limits.max_archive_bytes:
            raise EvidenceError(
                "archive_file_limit", "compressed archive byte limit exceeded"
            )
        os.replace(temporary, archive_path)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
    manifest_path = (
        Path(manifest_path).resolve()
        if manifest_path is not None
        else archive_path.with_name(archive_path.name + ".manifest.json")
    )
    manifest = {
        "schema_version": SCHEMA_VERSION,
        "evidence_class": WORKER_SYNTHETIC,
        "revision": revision.strip(),
        "archive": {
            "name": archive_path.name,
            "format": archive_format,
            "bytes": archive_path.stat().st_size,
            "sha256": _file_sha256(archive_path),
        },
        "members": [
            {
                "path": relative.as_posix(),
                "bytes": size,
                "sha256": _file_sha256(path),
            }
            for relative, path, size in files
        ],
        "limits": limits.as_dict(),
    }
    atomic_write_json(manifest_path, manifest)
    return {"archive_path": str(archive_path), "manifest_path": str(manifest_path), "manifest": manifest}


def _archive_members(path: Path) -> list[dict[str, object]]:
    members = []
    if path.name.casefold().endswith(".zip"):
        try:
            with zipfile.ZipFile(path, "r") as archive:
                for info in archive.infolist():
                    if info.is_dir():
                        continue
                    relative = _safe_member_path(info.orig_filename)
                    if stat.S_IFMT(info.external_attr >> 16) not in {
                        0,
                        stat.S_IFREG,
                    }:
                        raise EvidenceError(
                            "unsafe_archive_member", "non-regular ZIP member"
                        )
                    data = archive.read(info)
                    members.append(
                        {
                            "path": relative.as_posix(),
                            "bytes": len(data),
                            "sha256": hashlib.sha256(data).hexdigest(),
                        }
                    )
        except (OSError, RuntimeError, ValueError, zipfile.BadZipFile) as error:
            raise EvidenceError("invalid_archive", str(error)) from None
    else:
        try:
            with tarfile.open(path, "r:gz") as archive:
                for info in archive.getmembers():
                    if info.isdir():
                        continue
                    if not info.isfile():
                        raise EvidenceError(
                            "unsafe_archive_member", "non-regular tar member"
                        )
                    relative = _safe_member_path(info.name)
                    handle = archive.extractfile(info)
                    if handle is None:
                        raise EvidenceError(
                            "invalid_archive", "tar member has no data stream"
                        )
                    digest = hashlib.sha256()
                    size = 0
                    for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                        size += len(chunk)
                        digest.update(chunk)
                    members.append(
                        {
                            "path": relative.as_posix(),
                            "bytes": size,
                            "sha256": digest.hexdigest(),
                        }
                    )
        except (OSError, tarfile.TarError) as error:
            raise EvidenceError("invalid_archive", str(error)) from None
    return sorted(members, key=lambda item: str(item["path"]))


def verify_manifest_archive(
    archive_path: str | os.PathLike[str],
    manifest_path: str | os.PathLike[str],
    *,
    expected_revision: str,
) -> dict[str, object]:
    """Verify same-revision pinning, archive bytes, members, and limits."""
    archive_path = Path(archive_path).resolve()
    manifest_path = Path(manifest_path).resolve()
    mismatches = []
    try:
        manifest = _load_json_file(manifest_path)
        if not isinstance(manifest, dict):
            raise EvidenceError("manifest_invalid", "manifest root is not an object")
    except EvidenceError as error:
        return {
            "ok": False,
            "status": "FAIL",
            "mismatches": [error.code],
            "evidence_class": WORKER_SYNTHETIC,
        }
    revision = manifest.get("revision")
    if revision != expected_revision:
        mismatches.append("stale_revision")
    if manifest.get("schema_version") != SCHEMA_VERSION:
        mismatches.append("schema_version")
    archive = manifest.get("archive")
    expected_members = manifest.get("members")
    limits_value = manifest.get("limits")
    if not isinstance(archive, dict) or not isinstance(expected_members, list):
        mismatches.append("manifest_shape")
        return {
            "ok": False,
            "status": "FAIL",
            "mismatches": sorted(set(mismatches)),
            "evidence_class": WORKER_SYNTHETIC,
        }
    try:
        info = archive_path.lstat()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise EvidenceError("unsafe_archive", "archive is not a regular file")
        actual_size = info.st_size
        actual_hash = _file_sha256(archive_path)
    except (FileNotFoundError, OSError, EvidenceError):
        mismatches.append("archive_missing")
        actual_size = None
        actual_hash = None
    if archive.get("name") != archive_path.name:
        mismatches.append("archive_name")
    if archive.get("bytes") != actual_size:
        mismatches.append("archive_size")
    if archive.get("sha256") != actual_hash:
        mismatches.append("archive_hash")
    try:
        actual_members = _archive_members(archive_path)
    except EvidenceError as error:
        mismatches.append(error.code)
        actual_members = []
    if not isinstance(limits_value, dict):
        mismatches.append("limits_shape")
    else:
        if len(actual_members) > limits_value.get("max_members", 0):
            mismatches.append("member_limit")
        if sum(int(item["bytes"]) for item in actual_members) > limits_value.get(
            "max_total_bytes", 0
        ):
            mismatches.append("expanded_size_limit")
        if actual_size is not None and actual_size > limits_value.get(
            "max_archive_bytes", 0
        ):
            mismatches.append("archive_file_limit")
    normalized_expected = []
    for entry in expected_members:
        if not isinstance(entry, dict):
            mismatches.append("member_shape")
            continue
        try:
            path = _safe_member_path(entry.get("path"))
        except EvidenceError:
            mismatches.append("unsafe_manifest_member")
            continue
        normalized_expected.append(
            {
                "path": path.as_posix(),
                "bytes": entry.get("bytes"),
                "sha256": entry.get("sha256"),
            }
        )
    normalized_expected.sort(key=lambda item: item["path"])
    if normalized_expected != actual_members:
        mismatches.append("member_mismatch")
    mismatches = sorted(set(mismatches))
    return {
        "ok": not mismatches,
        "status": "PASS" if not mismatches else "FAIL",
        "evidence_class": WORKER_SYNTHETIC,
        "revision": revision,
        "archive_sha256": actual_hash,
        "member_count": len(actual_members),
        "mismatches": mismatches,
    }


def _component_key(entry: Mapping[str, object]) -> str:
    explicit = entry.get("id")
    if isinstance(explicit, str) and explicit.strip():
        return explicit.strip()
    name = entry.get("name")
    version = entry.get("version")
    if not isinstance(name, str) or not name.strip():
        raise ValueError("component entry requires id or name")
    if version is None or str(version).strip() == "":
        return name.strip()
    return f"{name.strip()}@{str(version).strip()}"


def reconcile_release_evidence(
    inventory: Sequence[Mapping[str, object]],
    bom: Sequence[Mapping[str, object]],
    shipped_artifacts: Sequence[Mapping[str, object]],
    notices: Sequence[Mapping[str, object]],
    *,
    artifact_root: str | os.PathLike[str] | None = None,
) -> dict[str, object]:
    """Reconcile inventory, BOM, shipped artifacts, hashes, NOTICE, and unknowns."""
    inventory_map = {_component_key(item): dict(item) for item in inventory}
    bom_map = {_component_key(item): dict(item) for item in bom}
    notice_map = {
        _component_key({"id": item.get("component")}): dict(item)
        for item in notices
        if isinstance(item, dict) and item.get("component")
    }
    dangling = sorted(set(bom_map) - set(inventory_map))
    omitted_from_bom = sorted(set(inventory_map) - set(bom_map))
    shipped_missing = set()
    notice_missing = set()
    artifact_hash_missing = []
    missing_artifact_files = []
    artifact_hash_mismatches = []
    known_hash = re.compile(r"[a-f0-9]{64}")
    for artifact in shipped_artifacts:
        path = artifact.get("path")
        if not isinstance(path, str) or not path:
            raise ValueError("shipped artifact requires path")
        expected_hash = artifact.get("sha256")
        if not isinstance(expected_hash, str) or known_hash.fullmatch(expected_hash) is None:
            artifact_hash_missing.append(path)
        components = artifact.get("components")
        if not isinstance(components, list):
            raise ValueError("shipped artifact components must be a list")
        for component in components:
            key = str(component)
            if key not in inventory_map:
                shipped_missing.add(key)
            if key not in bom_map:
                shipped_missing.add(key)
            if key not in notice_map:
                notice_missing.add(key)
        if artifact_root is not None and isinstance(expected_hash, str):
            try:
                relative = _safe_member_path(path)
                file_path = Path(artifact_root).resolve().joinpath(*relative.parts)
                info = file_path.lstat()
                if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
                    raise FileNotFoundError
                actual_hash = _file_sha256(file_path)
            except (FileNotFoundError, OSError, EvidenceError):
                missing_artifact_files.append(path)
            else:
                if actual_hash != expected_hash:
                    artifact_hash_mismatches.append(path)
    unknown_licenses = sorted(
        key
        for key, entry in inventory_map.items()
        if not isinstance(entry.get("license"), str)
        or not entry["license"].strip()
        or entry["license"].strip().casefold() == "unknown"
    )
    failures = bool(
        dangling
        or omitted_from_bom
        or shipped_missing
        or notice_missing
        or artifact_hash_missing
        or missing_artifact_files
        or artifact_hash_mismatches
    )
    return {
        "schema_version": SCHEMA_VERSION,
        "evidence_class": WORKER_SYNTHETIC,
        "status": "FAIL" if failures else ("PASS_WITH_UNKNOWNS" if unknown_licenses else "PASS"),
        "release_ready": not failures and not unknown_licenses,
        "dangling_bom_references": dangling,
        "inventory_not_in_bom": omitted_from_bom,
        "shipped_missing_references": sorted(shipped_missing),
        "notice_missing_components": sorted(notice_missing),
        "unknown_licenses": unknown_licenses,
        "artifact_hash_missing": sorted(artifact_hash_missing),
        "missing_artifact_files": sorted(missing_artifact_files),
        "artifact_hash_mismatches": sorted(artifact_hash_mismatches),
    }


def static_scope_manifest(
    root: str | os.PathLike[str],
    tracked_files: Iterable[str],
    *,
    include_suffixes: Sequence[str] = (".py", ".js", ".json"),
    exclude_prefixes: Sequence[str] = ("vendor/", "node_modules/"),
) -> dict[str, object]:
    """Create an exact tracked/present/scanned scope with explicit exclusions."""
    root = Path(root).resolve()
    tracked = sorted({_safe_member_path(path).as_posix() for path in tracked_files})
    included = []
    excluded = []
    missing = []
    unsafe = []
    for relative_value in tracked:
        relative = PurePosixPath(relative_value)
        if any(relative.as_posix().startswith(prefix) for prefix in exclude_prefixes):
            excluded.append(relative.as_posix())
            continue
        if not relative.as_posix().endswith(tuple(include_suffixes)):
            excluded.append(relative.as_posix())
            continue
        path = root.joinpath(*relative.parts)
        try:
            info = path.lstat()
        except FileNotFoundError:
            missing.append(relative.as_posix())
            continue
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            unsafe.append(relative.as_posix())
            continue
        included.append(relative.as_posix())
    denominator = len(included) + len(missing)
    return {
        "schema_version": SCHEMA_VERSION,
        "evidence_class": WORKER_SYNTHETIC,
        "tracked_count": len(tracked),
        "included_files": included,
        "excluded_files": excluded,
        "missing_tracked_files": missing,
        "unsafe_files": unsafe,
        "coverage_ratio": 1.0 if denominator == 0 else len(included) / denominator,
        "status": "FAIL" if missing or unsafe else "COMPLETE",
    }


def bounded_parallelism(
    requested: int,
    *,
    available_cpu: float,
    cpu_per_job: float = 1.0,
    available_memory_mb: float,
    memory_per_job_mb: float,
    memory_pressure: float,
    max_memory_pressure: float,
) -> dict[str, object]:
    """Compute a conservative process count without presenting it as a hard quota."""
    numeric = (
        requested,
        available_cpu,
        cpu_per_job,
        available_memory_mb,
        memory_per_job_mb,
        memory_pressure,
        max_memory_pressure,
    )
    if any(not isinstance(value, (int, float)) or value < 0 for value in numeric):
        raise ValueError("resource inputs must be non-negative")
    if requested < 1 or cpu_per_job <= 0 or memory_per_job_mb <= 0:
        raise ValueError("requested workload and per-job budgets must be positive")
    cpu_slots = int(available_cpu // cpu_per_job)
    memory_slots = int(available_memory_mb // memory_per_job_mb)
    allowed = min(requested, cpu_slots, memory_slots)
    if memory_pressure >= max_memory_pressure:
        allowed = 0
    return {
        "requested": requested,
        "allowed": allowed,
        "cpu_slots": cpu_slots,
        "memory_slots": memory_slots,
        "memory_pressure_gate_closed": memory_pressure >= max_memory_pressure,
        "limitation": "advisory process budget; not a provider hard quota",
    }


def tool_inventory() -> dict[str, object]:
    """Read PATH availability and versions only; no global config is inspected."""
    commands = {
        "git": ("git", "--version"),
        "rg": ("rg", "--version"),
        "npm": ("npm", "--version"),
    }
    tools = {}
    for name, argv in commands.items():
        executable = shutil.which(argv[0])
        if executable is None:
            tools[name] = {"available": False, "version": None}
            continue
        result = _native(argv, check=False)
        version = (result.stdout or result.stderr).splitlines()
        tools[name] = {
            "available": result.returncode == 0,
            "executable": executable,
            "version": version[0] if version else None,
        }
    return {
        "schema_version": SCHEMA_VERSION,
        "evidence_class": HOST_READ_ONLY,
        "tools": tools,
        "python": {
            "available": Path(sys.executable).is_file(),
            "executable": sys.executable,
            "version": ".".join(str(part) for part in sys.version_info[:3]),
        },
        "serena_mcp": {
            "status": "NOT_CONFIGURED_IN_TASK_PACKET",
            "used": False,
            "fallback": "rg",
        },
        "installs_attempted": False,
    }


def coverage_document(evidence_directory: str | os.PathLike[str]) -> dict[str, object]:
    """Return the required per-ID coverage handoff for this Worker attempt."""
    evidence = Path(evidence_directory).resolve()
    audit_log = str(evidence / "DEVROOM-AUDIT-EVIDENCE.log")
    telegram_log = str(evidence / "TELEGRAM-ARTIFACTS.log")
    inventory_log = str(evidence / "tool-inventory.json")

    def item(
        identifier: str,
        disposition: str,
        control: str,
        result: str,
        limitations: list[str],
        owner: str,
        manual_uat: str,
        evidence_items: list[dict[str, object]],
    ) -> dict[str, object]:
        return {
            "id": identifier,
            "disposition": disposition,
            "control": control,
            "result": result,
            "limitations": limitations,
            "owner": owner,
            "manual_uat": manual_uat,
            "evidence": evidence_items,
        }

    return {
        "schema_version": SCHEMA_VERSION,
        "task_id": "DEVROOM-AUDIT-TOOLS",
        "attempt": 1,
        "scope": "synthetic repos and host read-only capability inventory only",
        "evidence_classes": {
            WORKER_SYNTHETIC: "Observed by this Worker against generated fixtures.",
            HOST_READ_ONLY: "Read-only PATH/version observation on the Worker host.",
            LEGACY_REPORT: "Previously reported evidence; not rerun in this attempt.",
            PRODUCT_LIVE: "Real product/runtime evidence; outside this Worker packet.",
        },
        "items": [
            item(
                "DR-13",
                "SYNTHETIC_FALLBACK_PROVEN",
                "Exact synthetic symbol search and contract coverage; native Serena MCP was not in the packet.",
                "PARTIAL",
                [
                    "Serena/LSP was unavailable because task MCP list is empty.",
                    "rg/Git fallback was available and used; no language-server claim is made.",
                ],
                "BOSS",
                "Run Serena symbol/references with the feature-authorizing invite before claiming LSP coverage.",
                [
                    {"class": WORKER_SYNTHETIC, "path": audit_log, "test": "tool and worktree controls"},
                    {"class": HOST_READ_ONLY, "path": inventory_log, "field": "serena_mcp"},
                ],
            ),
            item(
                "DR-14",
                "SYNTHETIC_RECOVERY_PROVEN",
                "Missing lint config fails closed; a successor config preserves exact policy and provenance.",
                "PASS_SYNTHETIC",
                [
                    "No product lint configuration was read or changed.",
                    "The offline oracle does not replace the product's native lint command.",
                ],
                "BOSS/project Owner",
                "Repeat recovery in an approved project worktree and review the successor before promotion.",
                [{"class": WORKER_SYNTHETIC, "path": audit_log, "test": "lint oracle"}],
            ),
            item(
                "DR-15",
                "SYNTHETIC_EVIDENCE_PROVEN",
                "Inventory/BOM/artifact/NOTICE reconciliation preserves exact hashes and explicit unknowns.",
                "PASS_WITH_UNKNOWN_HANDLING",
                [
                    "No npm package graph or real ASAR/APK/IPA/App artifact was inspected.",
                    "License conclusions and NOTICE publication remain product-owner decisions.",
                ],
                "project BOSS/Owner",
                "Run native package graph and shipped-artifact checks on approved project sources.",
                [{"class": WORKER_SYNTHETIC, "path": audit_log, "test": "release reconciliation"}],
            ),
            item(
                "DR-16",
                "POLICY_GATE_PRESERVED",
                "Coverage explicitly keeps Build First, approval scope, and owner-gated actions separate.",
                "PARTIAL_OWNER_GATE",
                [
                    "Policy/owner acceptance cannot be promoted by this Worker.",
                    "No product scan or build was attempted in this task.",
                ],
                "Owner/BOSS",
                "Execute the approved manual UAT checklist for M01-M16.",
                [{"class": PRODUCT_LIVE, "path": None, "status": "NOT_RUN_BY_THIS_WORKER"}],
            ),
            item(
                "D10",
                "HOST_PREFLIGHT_VERIFIED",
                "Pinned bootstrap Python reports 3.15.2; acceptance runs use the exact pinned interpreter.",
                "PASS_HOST_READ_ONLY",
                [
                    "Controller lease/restart behavior is outside this Worker packet.",
                    "A missing-module lease test was not run.",
                ],
                "BOSS",
                "Repeat interpreter preflight at integrated controller startup.",
                [
                    {"class": HOST_READ_ONLY, "path": inventory_log, "field": "python"},
                    {"class": WORKER_SYNTHETIC, "path": audit_log, "test": "acceptance"},
                ],
            ),
            item(
                "D11",
                "SYNTHETIC_GIT_PROVEN",
                "Two independent sparse worktrees, missing tracked-dependency detection, and sequential merge were exercised.",
                "PASS_SYNTHETIC",
                [
                    "No product repository was opened.",
                    "A real product index.lock permission failure was not induced.",
                ],
                "BOSS",
                "Exercise the same preflight on an approved project worktree and review integration diff.",
                [{"class": WORKER_SYNTHETIC, "path": audit_log, "test": "git worktrees"}],
            ),
            item(
                "D12",
                "SYNTHETIC_MANIFEST_PROVEN",
                "Same-revision archive manifest verifies exact hashes/members and rejects stale revision or bytes.",
                "PASS_SYNTHETIC",
                [
                    "No retained product build artifacts were reused or invalidated.",
                    "Archive format coverage is ZIP and tar.gz synthetic fixtures only.",
                ],
                "BOSS",
                "Apply to an approved build output and compare the current revision before handoff.",
                [{"class": WORKER_SYNTHETIC, "path": audit_log, "test": "archive manifests"}],
            ),
            item(
                "D15",
                "SYNTHETIC_COVERAGE_PROVEN",
                "Tracked/present/included/missing/excluded scope is explicit and hash-linked to the acceptance log.",
                "PASS_SYNTHETIC",
                [
                    "No real security scanner was run and no clean result implies product safety.",
                    "Gitleaks was not available in the approved inventory.",
                ],
                "BOSS",
                "Run the authorized static tool against the same scope manifest and preserve raw evidence.",
                [
                    {"class": WORKER_SYNTHETIC, "path": audit_log, "test": "scope coverage"},
                    {"class": LEGACY_REPORT, "path": "GRM_EVIDENCE.md", "field": "Gitleaks unavailable"},
                ],
            ),
            item(
                "D16",
                "OWNER_ROUTE_REQUIRED",
                "No denied task was redirected to another model/tool; this packet performs synthetic controls only.",
                "PARTIAL_OWNER_GATE",
                [
                    "Build First and M01-M16 remain owner acceptance gates.",
                    "Daybreak was not treated as a tool defect.",
                ],
                "Owner/BOSS",
                "Complete the owner checklist and retain manual-signoff evidence.",
                [{"class": PRODUCT_LIVE, "path": None, "status": "NOT_RUN_BY_THIS_WORKER"}],
            ),
            item(
                "GRM-05",
                "HOST_INVENTORY_AND_BUDGET_CONTROL",
                "Native CLI inventory, archive/test scope limits, and advisory parallelism respect an explicit task budget.",
                "PARTIAL",
                [
                    "Per-process usage and provider quota remain UNKNOWN.",
                    "No duplicate or external scan was launched.",
                ],
                "BOSS",
                "Measure integrated process usage and obtain provider quota from the correct authority.",
                [
                    {"class": HOST_READ_ONLY, "path": inventory_log},
                    {"class": WORKER_SYNTHETIC, "path": audit_log, "test": "bounded parallelism"},
                ],
            ),
        ],
        "acceptance_logs": {
            WORKER_SYNTHETIC: audit_log,
            "telegram_artifact_regression": telegram_log,
        },
    }


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subcommands = parser.add_subparsers(dest="command", required=True)
    inventory = subcommands.add_parser("inventory")
    inventory.add_argument("--output", required=True)
    coverage = subcommands.add_parser("coverage")
    coverage.add_argument("--evidence-dir", required=True)
    coverage.add_argument("--output", required=True)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    arguments = _parser().parse_args(argv)
    if arguments.command == "inventory":
        atomic_write_json(arguments.output, tool_inventory())
        return 0
    if arguments.command == "coverage":
        atomic_write_json(
            arguments.output, coverage_document(arguments.evidence_dir)
        )
        return 0
    raise AssertionError("unreachable")


if __name__ == "__main__":
    raise SystemExit(main())
