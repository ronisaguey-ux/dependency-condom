#!/usr/bin/env bash
# install dependency-condom: dc CLI, OpenCode plugin, config hub links, scan timer.
set -euo pipefail
REPO="$(cd "$(dirname "$0")" && pwd)"
BIN="$HOME/.local/bin"
PLUGINS="$HOME/.config/opencode/plugins"
UNITS="$HOME/.config/systemd/user"
HUB="$HOME/config-hub"

mkdir -p "$BIN" "$PLUGINS" "$UNITS" "$HUB"

ln -sfn "$REPO/bin/dc" "$BIN/dc"
ln -sfn "$REPO/plugin/dependency-condom.ts" "$PLUGINS/dependency-condom.ts"
ln -sfn "$REPO/systemd/dependency-condom-scan.service" "$UNITS/dependency-condom-scan.service"
ln -sfn "$REPO/systemd/dependency-condom-scan.timer" "$UNITS/dependency-condom-scan.timer"

link_hub() {
  local name="$1" target="$2"
  if [ -e "$target" ] && [ ! -e "$HUB/$name" ]; then
    ln -s "$target" "$HUB/$name"
    echo "linked $HUB/$name -> $target"
  fi
}
link_hub opencode "$HOME/.config/opencode"
link_hub systemd "$HOME/.config/systemd/user"
link_hub tcc "$HOME/.config/tool-call-compactor"
link_hub bots "/home/roni/Roni_workspace/infra/telegram"
link_hub routines "$HOME/.local/bin"

systemctl --user daemon-reload
systemctl --user enable --now dependency-condom-scan.timer
"$BIN/dc" scan --json
