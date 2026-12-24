"""Logical resource claims for the Dev Room admission ledger."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping

SHARED = "SHARED"
EXCLUSIVE = "EXCLUSIVE"
CLAIM_ID = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.:/@+\-]{0,159}")
DOCKER_NAME = re.compile(r"[a-z0-9][a-z0-9_.-]{0,62}")
DOCKER_IMAGE = re.compile(
    r"(?=.{1,255}$)"
    r"[a-z0-9][a-z0-9._-]*(?::[0-9]+)?"
    r"(?:/[a-z0-9][a-z0-9._-]*)*"
    r"(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?"
    r"(?:@sha256:[0-9a-f]{64})?"
)


def normalize_claims(value):
    if not isinstance(value, dict):
        raise ValueError("resource_claims must be an object")
    for name, mode in value.items():
        if not isinstance(name, str) or not CLAIM_ID.fullmatch(name):
            raise ValueError("Invalid resource claim identifier")
        if mode not in (SHARED, EXCLUSIVE):
            raise ValueError("Use SHARED or EXCLUSIVE for named resource claims")
    return dict(value)


def claims(record):
    # The pre-scheduler shared_resources field represented exclusive locks.
    result = dict(record.get("resource_claims", {}))
    for name, mode in record.get("lab_claims", {}).items():
        if result.get(name) != EXCLUSIVE:
            result[name] = mode
    result.update(dict.fromkeys(record.get("shared_resources", []), EXCLUSIVE))
    return result


def conflicts(left, right):
    return sorted(
        name for name in left.keys() & right.keys()
        if EXCLUSIVE in (left[name], right[name])
    )


def environment_claim(environment_id):
    return f"lab:environment:{environment_id}"


def docker_resources(raw, *, environment_id, project_id, task_id, attempt):
    if not isinstance(raw, Mapping):
        raise ValueError("lab.docker must be an object")
    allowed = {"mode", "ports", "containers", "compose_projects", "networks", "volumes", "databases", "images"}
    if raw.keys() - allowed:
        raise ValueError("Unknown lab.docker resource field")
    mode = raw.get("mode", "shared")
    if mode not in ("shared", "exclusive"):
        raise ValueError("lab.docker.mode must be shared or exclusive")
    digest = hashlib.sha256(f"{project_id}\0{task_id}\0{attempt}".encode()).hexdigest()
    namespace = f"room-{digest[:20]}"
    engine = environment_claim(environment_id)
    result = {engine: SHARED if mode == "shared" else EXCLUSIVE}
    ports = raw.get("ports", [])
    if not isinstance(ports, list):
        raise ValueError("lab.docker.ports must be a list of host ports")
    for port in ports:
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("lab.docker.ports expects integer host ports from 1 to 65535")
        # One host port is exclusive across addresses, protocols and runtimes.
        result[f"host:port:{port}"] = EXCLUSIVE
    for field in sorted(allowed - {"mode", "ports"}):
        names = raw.get(field, [])
        name_pattern = DOCKER_IMAGE if field == "images" else DOCKER_NAME
        if not isinstance(names, list) or any(
            not isinstance(name, str) or not name_pattern.fullmatch(name) for name in names
        ):
            detail = "image references" if field == "images" else "lowercase fixed names"
            raise ValueError(f"lab.docker.{field} must list valid {detail}")
        for name in names:
            result[f"{engine}:{field}:{name}"] = EXCLUSIVE
    return result, namespace
