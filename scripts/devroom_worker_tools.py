"""Render task-selected, self-contained Worker tools.

The controller calls :func:`render_selected` after creating an isolated Worker
home.  This module deliberately has no knowledge of authentication, provider
processes, or the existing CUA renderer.  Its only source of tool metadata is
the fixed ``config/tools.json`` registry and its only dynamic state is the
current task packet's ``tools.skills`` and ``tools.mcp`` allowlists.

Integration notes:

* Call this for both Developer and QA Worker types, after
  ``devroom_cua`` has completed.  A CUA packet remains controlled solely by
  ``devroom_cua``; unknown MCP IDs here are ignored.
* Pass an atomic writer as ``write_text(path, text)``.  The same Codex config
  schema is rendered for every provider.
* ``.devroom-worker-tools.json`` records only entries owned by this renderer so
  later calls can remove managed stale state without touching other files.
* The test-only ``worker-conformance`` MCP is enabled only for an exact
  ``FINAL-WORKER-PARITY`` task-id prefix or an explicit controller designation,
  only when explicitly selected by ``tools.mcp``.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
import hashlib
import json
from pathlib import Path
import re
import sys
import tomllib
from typing import Any


SCHEMA_VERSION = 1
MANAGED_BY = "devroom_worker_tools"
MANIFEST_NAME = ".devroom-worker-tools.json"
CONFIG_NAME = "config.toml"
MCP_NAME = "worker-conformance"
PROBE_RELATIVE_PATH = Path("scripts") / "devroom_worker_mcp_probe.py"
CONFORMANCE_TASK_PREFIX = "FINAL-WORKER-PARITY"
CONFORMANCE_DESIGNATION = "worker-conformance"

# These are the only skill IDs this renderer knows how to materialize.  The
# registry supplies the reviewed source path; task packets cannot supply paths.
SUPPORTED_SKILLS = {
    "skill.agents.build-test-fix": "build-test-fix",
    "skill.agents.scoped-context": "scoped-context",
}

# Accept only task selections shaped like the fixed MCP entry.  Aliases are
# present for compatibility with controller packet spellings already in use.
SUPPORTED_MCP_SELECTORS = {
    MCP_NAME,
    "mcp.worker-conformance",
    "mcp.room.worker-conformance",
}

MANAGED_BLOCK_BEGIN = "# BEGIN DEVROOM MANAGED WORKER TOOLS"
MANAGED_BLOCK_END = "# END DEVROOM MANAGED WORKER TOOLS"
_MANAGED_BLOCK_RE = re.compile(
    rf"(?ms)^{re.escape(MANAGED_BLOCK_BEGIN)}\n.*?^{re.escape(MANAGED_BLOCK_END)}\n?"
)

WriteText = Callable[[Path, str], object]


def render_selected(
    task: Mapping[str, Any],
    root: str | Path,
    worker_home: str | Path,
    config: Mapping[str, Any] | str | Path,
    write_text: WriteText,
) -> dict[str, Any]:
    """Materialize selected skills and the narrowly scoped conformance MCP.

    The operation is fail-closed for ambiguous trusted registry data and
    transparent for unselected or unsupported task IDs.  It never reads task
    supplied filesystem paths and never copies skill support directories.
    """

    if not isinstance(task, Mapping):
        raise TypeError("task must be a mapping")
    if not callable(write_text):
        raise TypeError("write_text must be callable")

    root_path = Path(root).resolve()
    home_path = Path(worker_home).resolve()
    home_path.mkdir(parents=True, exist_ok=True)

    registry = _load_registry(config)
    tools = task.get("tools", {})
    if not isinstance(tools, Mapping):
        tools = {}

    previous = _load_manifest(home_path)
    selected_skill_ids = _selected_skill_ids(tools)
    rendered_skills: list[str] = []
    ignored: list[str] = []

    for skill_id in sorted(selected_skill_ids):
        result = _render_skill(
            skill_id=skill_id,
            registry=registry,
            home_path=home_path,
            previous=previous,
            write_text=write_text,
        )
        if result["status"] == "rendered":
            rendered_skills.append(skill_id)
        else:
            ignored.append(f"{skill_id}:{result['reason']}")

    removed_skills = _clean_stale_skills(
        previous=previous,
        selected_skill_ids=selected_skill_ids,
        home_path=home_path,
    )

    mcp_result = _render_mcp(
        task=task,
        tools=tools,
        root_path=root_path,
        home_path=home_path,
        write_text=write_text,
    )
    if mcp_result.get("ignored_reason"):
        ignored.append(f"{MCP_NAME}:{mcp_result['ignored_reason']}")

    skill_state = _current_skill_state(
        previous=previous,
        rendered_skills=rendered_skills,
        selected_skill_ids=selected_skill_ids,
        home_path=home_path,
    )
    manifest = {
        "schema_version": SCHEMA_VERSION,
        "managed_by": MANAGED_BY,
        "skills": skill_state,
        "mcp": MCP_NAME if mcp_result["status"] == "rendered" else None,
    }
    _write_json(write_text, home_path / MANIFEST_NAME, manifest)

    return {
        "schema_version": SCHEMA_VERSION,
        "skills_rendered": rendered_skills,
        "skills_removed": removed_skills,
        "mcp": MCP_NAME if mcp_result["status"] == "rendered" else None,
        "mcp_removed": bool(mcp_result.get("removed")),
        "ignored": ignored,
    }


def _load_registry(
    config: Mapping[str, Any] | str | Path,
) -> dict[str, dict[str, Any]]:
    if isinstance(config, Mapping):
        raw = config
    else:
        raw = json.loads(Path(config).read_text(encoding="utf-8"))

    entries = raw.get("entries")
    if not isinstance(entries, list):
        return {}

    registry: dict[str, dict[str, Any]] = {}
    ambiguous: set[str] = set()
    for entry in entries:
        if not isinstance(entry, Mapping):
            continue
        entry_id = entry.get("id")
        if not isinstance(entry_id, str):
            continue
        if entry_id in registry or entry_id in ambiguous:
            registry.pop(entry_id, None)
            ambiguous.add(entry_id)
            continue
        registry[entry_id] = dict(entry)
    return registry


def _selected_skill_ids(tools: Mapping[str, Any]) -> set[str]:
    raw = tools.get("skills", [])
    if not isinstance(raw, list):
        return set()
    return {
        value
        for value in raw
        if isinstance(value, str) and value in SUPPORTED_SKILLS
    }


def _render_skill(
    *,
    skill_id: str,
    registry: Mapping[str, dict[str, Any]],
    home_path: Path,
    previous: Mapping[str, Any],
    write_text: WriteText,
) -> dict[str, str]:
    skill_name = SUPPORTED_SKILLS[skill_id]
    entry = registry.get(skill_id)
    if not entry or entry.get("type") != "skill":
        return {"status": "ignored", "reason": "registry_missing"}

    invocation = entry.get("invocation")
    if not isinstance(invocation, str):
        return {"status": "ignored", "reason": "registry_path_invalid"}

    source = Path(invocation)
    if (
        not source.is_absolute()
        or source.name != "SKILL.md"
        or source.parent.name != skill_name
        or not source.is_file()
    ):
        return {"status": "ignored", "reason": "registry_path_invalid"}

    relative_path = Path("skills") / skill_name / "SKILL.md"
    destination = home_path / relative_path
    if not _is_within(destination, home_path):
        return {"status": "ignored", "reason": "destination_invalid"}

    previous_skills = previous.get("skills")
    was_managed = isinstance(previous_skills, Mapping) and skill_id in previous_skills
    if destination.exists() and not was_managed:
        return {"status": "ignored", "reason": "unmanaged_conflict"}

    try:
        content = source.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return {"status": "ignored", "reason": "source_unreadable"}

    destination.parent.mkdir(parents=True, exist_ok=True)
    write_text(destination, content)
    return {"status": "rendered", "reason": ""}


def _clean_stale_skills(
    *,
    previous: Mapping[str, Any],
    selected_skill_ids: set[str],
    home_path: Path,
) -> list[str]:
    previous_skills = previous.get("skills")
    if not isinstance(previous_skills, Mapping):
        return []

    removed: list[str] = []
    for skill_id, state in previous_skills.items():
        if not isinstance(skill_id, str) or skill_id in selected_skill_ids:
            continue
        skill_name = SUPPORTED_SKILLS.get(skill_id)
        if skill_name is None or not isinstance(state, Mapping):
            continue

        expected_relative = Path("skills") / skill_name / "SKILL.md"
        recorded_path = state.get("path")
        recorded_hash = state.get("sha256")
        if recorded_path != expected_relative.as_posix():
            continue

        skill_path = home_path / expected_relative
        if not _is_within(skill_path, home_path):
            continue
        if not skill_path.is_file() or skill_path.is_symlink():
            continue

        try:
            current_hash = hashlib.sha256(skill_path.read_bytes()).hexdigest()
        except (OSError, PermissionError):
            continue
        if current_hash != recorded_hash:
            continue
        try:
            skill_path.unlink()
            skill_path.parent.rmdir()
        except (OSError, PermissionError):
            continue
        removed.append(skill_id)
    return removed


def _current_skill_state(
    *,
    previous: Mapping[str, Any],
    rendered_skills: Sequence[str],
    selected_skill_ids: set[str],
    home_path: Path,
) -> dict[str, dict[str, str]]:
    previous_skills = previous.get("skills")
    state: dict[str, dict[str, str]] = {}
    for skill_id in rendered_skills:
        skill_name = SUPPORTED_SKILLS[skill_id]
        relative_path = Path("skills") / skill_name / "SKILL.md"
        skill_path = home_path / relative_path
        if not skill_path.is_file():
            continue
        state[skill_id] = {
            "path": relative_path.as_posix(),
            "sha256": hashlib.sha256(skill_path.read_bytes()).hexdigest(),
        }

    # If a selected skill temporarily cannot be refreshed, retain its previous
    # ownership record so a later deselection can still remove only that file.
    if isinstance(previous_skills, Mapping):
        for skill_id, value in previous_skills.items():
            if skill_id in state or skill_id not in selected_skill_ids:
                continue
            if isinstance(value, Mapping):
                state[skill_id] = {
                    key: str(value[key])
                    for key in ("path", "sha256")
                    if key in value
                }
    return state


def _render_mcp(
    *,
    task: Mapping[str, Any],
    tools: Mapping[str, Any],
    root_path: Path,
    home_path: Path,
    write_text: WriteText,
) -> dict[str, Any]:
    config_path = home_path / CONFIG_NAME
    if config_path.is_symlink():
        return {"status": "ignored", "ignored_reason": "config_symlink"}

    original = (
        config_path.read_text(encoding="utf-8") if config_path.is_file() else None
    )
    without_managed = _strip_managed_block(original) if original is not None else None
    removed = original is not None and without_managed != original

    selected = _mcp_selected(tools) and _conformance_designated(task)
    if not selected:
        _remove_managed_config_if_needed(
            config_path, without_managed, removed, write_text
        )
        return {"status": "absent", "removed": removed}

    probe_path = (root_path / PROBE_RELATIVE_PATH).resolve()
    if (
        probe_path.is_symlink()
        or not probe_path.is_file()
        or not _is_within(probe_path, root_path / "scripts")
    ):
        _remove_managed_config_if_needed(
            config_path, without_managed, removed, write_text
        )
        return {
            "status": "ignored",
            "ignored_reason": "probe_missing",
            "removed": removed,
        }

    existing_without_managed = without_managed or ""
    try:
        parsed = tomllib.loads(existing_without_managed)
    except tomllib.TOMLDecodeError:
        _remove_managed_config_if_needed(
            config_path, without_managed, removed, write_text
        )
        return {
            "status": "ignored",
            "ignored_reason": "config_invalid",
            "removed": removed,
        }
    mcp_servers = parsed.get("mcp_servers")
    if isinstance(mcp_servers, Mapping) and MCP_NAME in mcp_servers:
        _remove_managed_config_if_needed(
            config_path, without_managed, removed, write_text
        )
        return {
            "status": "ignored",
            "ignored_reason": "unmanaged_mcp_conflict",
            "removed": removed,
        }

    command = str(Path(sys.executable).resolve())
    probe_arg = str(probe_path)
    block = "\n".join(
        [
            MANAGED_BLOCK_BEGIN,
            f"# {MCP_NAME}: benign zero-network hash-marker stdio probe",
            f"[mcp_servers.{MCP_NAME}]",
            f"command = {json.dumps(command)}",
            f"args = [{json.dumps(probe_arg)}]",
            'enabled_tools = ["echo_digest"]',
            f"[mcp_servers.{MCP_NAME}.tools.echo_digest]",
            'approval_mode = "approve"',
            MANAGED_BLOCK_END,
            "",
        ]
    )
    prefix = existing_without_managed
    if prefix and not prefix.endswith("\n"):
        prefix += "\n"
    if prefix:
        prefix += "\n"
    write_text(config_path, prefix + block)
    return {"status": "rendered", "removed": removed}


def _remove_managed_config_if_needed(
    config_path: Path,
    without_managed: str | None,
    removed: bool,
    write_text: WriteText,
) -> None:
    if not removed:
        return
    if without_managed:
        write_text(config_path, without_managed)
    elif config_path.exists():
        config_path.unlink()


def _mcp_selected(tools: Mapping[str, Any]) -> bool:
    raw = tools.get("mcp", [])
    if not isinstance(raw, list):
        return False
    for item in raw:
        if isinstance(item, str) and item in SUPPORTED_MCP_SELECTORS:
            return True
        if not isinstance(item, Mapping):
            continue
        for key in ("id", "name"):
            value = item.get(key)
            if isinstance(value, str) and value in SUPPORTED_MCP_SELECTORS:
                return True
    return False


def _conformance_designated(task: Mapping[str, Any]) -> bool:
    task_id = task.get("task_id")
    if isinstance(task_id, str) and task_id.startswith(CONFORMANCE_TASK_PREFIX):
        return True

    designation = task.get("worker_conformance_designation")
    if designation == CONFORMANCE_DESIGNATION:
        return True
    tools = task.get("tools")
    return isinstance(tools, Mapping) and (
        tools.get("worker_conformance_designation") == CONFORMANCE_DESIGNATION
    )


def _strip_managed_block(text: str | None) -> str | None:
    if text is None:
        return None
    return _MANAGED_BLOCK_RE.sub("", text)


def _load_manifest(home_path: Path) -> dict[str, Any]:
    path = home_path / MANIFEST_NAME
    if not path.is_file() or path.is_symlink():
        return {}
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return {}
    if (
        not isinstance(value, dict)
        or value.get("schema_version") != SCHEMA_VERSION
        or value.get("managed_by") != MANAGED_BY
    ):
        return {}
    return value


def _write_json(
    write_text: WriteText,
    path: Path,
    value: Mapping[str, Any],
) -> None:
    write_text(path, json.dumps(value, indent=2, sort_keys=True) + "\n")


def _is_within(path: Path, parent: Path) -> bool:
    try:
        path.resolve().relative_to(parent.resolve())
    except (OSError, ValueError):
        return False
    return True
