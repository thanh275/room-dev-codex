#!/bin/bash
set -eu
dev_launcher_dir="$(cd -- "$(dirname -- "$0")" && pwd -P)"
exec python3 "$dev_launcher_dir/../scripts/devroom_telegram.py" status "$@"
