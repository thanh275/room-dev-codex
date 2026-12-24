#!/bin/bash
set -eu
dev_launcher_dir="$(cd -- "$(dirname -- "$0")" && pwd -P)"
python3 "$dev_launcher_dir/../scripts/devroom_telegram.py" pair "$@"
if [ -t 0 ]; then read -r -p "Giữ cửa sổ này trong lúc ghép nối. Nhấn Return để đóng. " dev_answer; fi
