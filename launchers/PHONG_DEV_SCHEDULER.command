#!/bin/bash
# Resolve the selected room only. Never fall back to a different installation.
set -u
here="$(cd -- "$(dirname -- "$0")" && pwd -P)" || exit 1
root="$(cd -- "${PHONG_DEV_ROOT:-$here/..}" && pwd -P)" || exit 1
cd "$root" || exit 1
python="$root/runtime/tools/bootstrap-venv/bin/python"
if [ ! -x "$python" ] || [ ! -f "$root/scripts/devroom_scheduler_menu.py" ]; then
  printf 'Thiếu Python hoặc menu Scheduler. Xem START_DEV.md trong %s.\n' "$root" >&2
  exit 1
fi
"$python" -B "$root/scripts/devroom_scheduler_menu.py"
rc=$?
if [ "$rc" -ne 0 ] && [ -t 0 ]; then read -r -p 'Nhấn Enter để đóng. '; fi
exit "$rc"
