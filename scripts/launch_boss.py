#!/usr/bin/env python3
"""Launch the new room's Boss without modifying any existing Codex profile.

All paths are derived from this package. CODEX_HOME is set only in the child
process environment. This program never reads key.txt or copies auth.json.
"""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import uuid

PACKAGE_ROOT = Path(__file__).resolve().parents[1]
EXTENSION_ID = "openai.chatgpt"


class LaunchError(Exception):
    """A concise user-facing error."""


def room_paths(root=PACKAGE_ROOT):
    root = Path(root).resolve()
    return {
        "root": root,
        "template": root / "config" / "templates" / "boss.toml",
        "boss_home": root / "config" / "codex" / "boss",
        "boss_config": root / "config" / "codex" / "boss" / "config.toml",
        "vscode_data": root / "runtime" / "vscode-user-data",
        "vscode_extensions": root / "runtime" / "vscode-extensions",
    }


def checked_local_path(path, root):
    if path.is_symlink():
        raise LaunchError("A room-owned path is a symlink; use a normal local folder/file.")
    try:
        path.resolve().relative_to(root.resolve())
    except ValueError:
        raise LaunchError("A room-owned path resolves outside the new room.") from None


def prepare(root=PACKAGE_ROOT, dry_run=False):
    paths = room_paths(root)
    for name in ("template", "boss_home", "boss_config", "vscode_data", "vscode_extensions"):
        checked_local_path(paths[name], paths["root"])
    if not paths["template"].is_file():
        raise LaunchError("Missing config/templates/boss.toml; restore the complete starter package.")
    if dry_run:
        return paths
    for name in ("boss_home", "vscode_data", "vscode_extensions"):
        paths[name].mkdir(parents=True, exist_ok=True, mode=0o700)
    # Exclusive create preserves an existing config byte-for-byte, including
    # edits made by the Boss after bootstrap.
    try:
        with paths["boss_config"].open("xb") as output:
            os.chmod(paths["boss_config"], 0o600)
            output.write(paths["template"].read_bytes())
    except FileExistsError:
        if not paths["boss_config"].is_file():
            raise LaunchError("The Boss config path exists but is not a regular file.") from None
    return paths


def find_code():
    candidates = [
        Path("/Applications/Visual Studio Code.app/Contents/Resources/app/bin/code"),
        Path.home() / "Applications/Visual Studio Code.app/Contents/Resources/app/bin/code",
    ]
    for candidate in candidates:
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return shutil.which("code")


def child_environment(paths):
    result = os.environ.copy()
    result["CODEX_HOME"] = str(paths["boss_home"])
    # The Boss uses its own ChatGPT login. Do not let ambient API variables
    # silently select another authentication method for this child process.
    for name in ("CODEX_API_KEY", "CODEX_ACCESS_TOKEN", "CODEX_SQLITE_HOME",
                 "OPENAI_API_KEY", "OPENAI_BASE_URL", "DEEPSEEK_API_KEY",
                 "VSCODE_IPC_HOOK_CLI"):
        result.pop(name, None)
    return result


def installed_extension_version():
    """Inspect only normal VS Code extension package metadata, never settings."""
    candidates = []
    base = Path.home() / ".vscode" / "extensions"
    if not base.is_dir():
        return None
    for package in base.glob("openai.chatgpt-*/package.json"):
        try:
            if package.stat().st_size > 1024 * 1024:
                continue
            data = json.loads(package.read_text(encoding="utf-8"))
            version = data.get("version", "")
            if data.get("publisher", "").lower() != "openai" or data.get("name", "").lower() != "chatgpt":
                continue
            match = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)(?:[-+][0-9A-Za-z.-]+)?", version)
            if match:
                candidates.append((tuple(int(n) for n in match.groups()), version))
        except (OSError, ValueError, TypeError):
            continue
    return max(candidates)[1] if candidates else None


def code_options(paths):
    return ["--user-data-dir", str(paths["vscode_data"]), "--extensions-dir", str(paths["vscode_extensions"])]


def extension_present(code, paths, env):
    try:
        result = subprocess.run(
            [code] + code_options(paths) + ["--list-extensions"],
            cwd=str(paths["root"]), env=env, text=True,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=45,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise LaunchError("Could not inspect extensions in the private VS Code instance.") from None
    if result.returncode != 0:
        raise LaunchError("Private VS Code extension inventory failed; no global installation was changed.")
    return EXTENSION_ID in {line.strip().lower() for line in result.stdout.splitlines()}


def ensure_extension(code, paths, env):
    if extension_present(code, paths, env):
        return
    version = installed_extension_version()
    targets = [EXTENSION_ID + "@" + version, EXTENSION_ID] if version else [EXTENSION_ID]
    for target in targets:
        print("Installing " + target + " into this room's private VS Code extension directory.", flush=True)
        try:
            result = subprocess.run(
                [code] + code_options(paths) + ["--install-extension", target],
                cwd=str(paths["root"]), env=env, text=True,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=240,
            )
        except subprocess.TimeoutExpired:
            raise LaunchError("Codex extension installation timed out. Re-run the launcher to inspect its current state.") from None
        except OSError:
            raise LaunchError("VS Code could not start the private extension installer.") from None
        if result.returncode == 0 and extension_present(code, paths, env):
            return
    raise LaunchError("Could not install openai.chatgpt into the private instance. Check network/Marketplace access and retry.")


def open_workspace(paths):
    location = paths["root"] / "runtime" / "boss" / "windows"
    checked_local_path(location, paths["root"])
    if location.resolve() != location:
        raise LaunchError("BOSS workspace directory must be room-owned")
    location.mkdir(parents=True, exist_ok=True, mode=0o700)
    workspace = location / (uuid.uuid4().hex + ".code-workspace")
    with workspace.open("x", encoding="utf-8") as output:
        os.fchmod(output.fileno(), 0o600)
        json.dump({"folders": [{"path": str(paths["root"])}]}, output)
    return workspace


def main(argv=None):
    parser = argparse.ArgumentParser(description="Open a private Codex Boss for ROOM DEV CODEX.")
    parser.add_argument("mode", choices=("prepare", "check", "vscode", "cli"))
    parser.add_argument("--dry-run", action="store_true", help="Show non-secret paths and commands without writing or launching.")
    args = parser.parse_args(argv)
    try:
        if sys.version_info < (3, 9):
            raise LaunchError("Python 3.9 or later is required.")
        code = find_code()
        codex = shutil.which("codex")
        if not args.dry_run:
            if args.mode == "vscode" and not code:
                raise LaunchError("VS Code was not found. Install its 'code' command and retry.")
            if args.mode == "cli" and not codex:
                raise LaunchError("Codex CLI was not found. Install the official CLI and retry.")
        paths = prepare(dry_run=args.dry_run or args.mode == "check")
        command = None
        if args.mode == "vscode":
            command = [code or "code"] + code_options(paths) + ["--new-window", str(paths["root"])]
        elif args.mode == "cli":
            command = [codex or "codex", "-C", str(paths["root"])]
        if args.dry_run or args.mode in ("prepare", "check"):
            print(json.dumps({
                "mode": args.mode,
                "dry_run": args.dry_run,
                "room_root": str(paths["root"]),
                "child_CODEX_HOME": str(paths["boss_home"]),
                "boss_config_exists": paths["boss_config"].is_file(),
                "vscode_user_data": str(paths["vscode_data"]),
                "vscode_extensions": str(paths["vscode_extensions"]),
                "code_found": bool(code),
                "codex_found": bool(codex),
                "command": command,
            }, indent=2, ensure_ascii=False))
            return 0
        env = child_environment(paths)
        if args.mode == "vscode":
            ensure_extension(code, paths, env)
            command[-1] = str(open_workspace(paths))
        else:
            result = subprocess.run([codex, "login", "status"], cwd=str(paths["root"]), env=env,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
            if result.returncode != 0:
                print("Sign in with ChatGPT for this room's Boss. Existing login files will not be copied.", flush=True)
                if subprocess.call([codex, "login"], cwd=str(paths["root"]), env=env) != 0:
                    raise LaunchError("ChatGPT login did not finish. Re-run this launcher when ready.")

        # Readiness is complete. start() also preserves a running Scheduler.
        from devroom_scheduler import start as start_scheduler
        from devroom_events import EventError
        try:
            start_scheduler(paths["root"])
        except EventError as exc:
            raise LaunchError(str(exc)) from exc
        if args.mode == "vscode":
            if (paths["root"] / "telegram_token.txt").is_file():
                subprocess.Popen([sys.executable, str(paths["root"] / "scripts" / "devroom_telegram.py"), "ensure"],
                                 cwd=paths["root"], stdin=subprocess.DEVNULL,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            print("Opening this room's Boss. Sign in with ChatGPT once if requested, then state the goal and project path.", flush=True)
            subprocess.Popen(command, cwd=str(paths["root"]), env=env,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return 0
        print("Opening Codex Boss for daily operation. State the goal and project path.", flush=True)
        os.chdir(paths["root"])
        os.execvpe(codex, command, env)
        return 0
    except LaunchError as exc:
        print("Boss launcher: " + str(exc), file=sys.stderr)
        return 2
    except (OSError, subprocess.SubprocessError, ValueError):
        print("Boss launcher: operation failed. Check the new room's paths and installed tools; no global config was edited.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
