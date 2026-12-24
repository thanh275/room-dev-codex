#!/bin/bash
set -u
dev_launcher_dir="$(cd -- "$(dirname -- "$0")" && pwd -P)" || exit 2
python_bin="$dev_launcher_dir/../runtime/tools/bootstrap-venv/bin/python"
if [ ! -x "$python_bin" ]; then
  python_bin="$(command -v python3 || true)"
fi
if [ ! -x "$python_bin" ]; then
  printf '%s\n' 'Python is required. Set up the room environment as described in START_DEV.md.'
  if [ -t 0 ]; then read -r -p 'Press Return to close. ' dev_answer; fi
  exit 2
fi
"$python_bin" -B "$dev_launcher_dir/../scripts/launch_boss.py" vscode "$@"
dev_exit=$?
if [ "$dev_exit" -ne 0 ] && [ -t 0 ]; then
  read -r -p 'The launcher needs attention. Press Return to close. ' dev_answer
fi
exit "$dev_exit"
