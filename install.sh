#!/usr/bin/env bash
# Instala o netmonitor como servicos systemd de usuario (Linux, sem sudo).
# Uso: ./install.sh
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
mkdir -p "$HOME/.config/systemd/user" "$DIR/data" "$DIR/logs" "$DIR/snapshots" "$DIR/reports"
for u in netmonitor netmonitor-web; do
  sed "s#__PROJECT_DIR__#$DIR#g" "$DIR/$u.service" > "$HOME/.config/systemd/user/$u.service"
done
systemctl --user daemon-reload
# continua rodando apos logout e no boot (sem depender de sessao aberta)
loginctl enable-linger "$USER" 2>/dev/null || true
systemctl --user enable --now netmonitor netmonitor-web
echo "netmonitor instalado. Abra: http://127.0.0.1:8787/ e faca a configuracao do roteador no assistente."
