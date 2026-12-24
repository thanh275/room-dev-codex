#!/bin/zsh
set -eu
room_dir="${0:A:h:h}"
fallback_dir="$room_dir/config/codex/fallback-login"
if [[ ! -d "$fallback_dir" || -L "$fallback_dir" || ! -f "$fallback_dir/config.toml" || -L "$fallback_dir/config.toml" ]]; then
  print -u2 'Login Worker profile is unavailable. Ask BOSS to provision it.'
  exit 1
fi
cd "$room_dir"
exec /usr/bin/env -u OPENAI_API_KEY -u DEEPSEEK_API_KEY -u CODEX_ACCESS_TOKEN CODEX_HOME="$fallback_dir" /opt/homebrew/bin/codex login
