#!/bin/zsh
set -euo pipefail

room_root="${0:A:h:h}"
python_bin="$room_root/runtime/tools/bootstrap-venv/bin/python"
if [[ ! -x "$python_bin" ]]; then
  python_bin="$(command -v python3)"
fi

if [[ "$#" -lt 1 ]]; then
  print -u2 "usage: OPEN_WORKER.command <task-id>"
  exit 64
fi

task_id="$1"
exec "$python_bin" "$room_root/scripts/devroom.py" dispatch "$room_root/tasks/$task_id/task.json"
