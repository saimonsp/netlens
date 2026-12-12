#!/usr/bin/env bash
# NetLens — inicia/para agente + dashboard com um comando.
# Uso:  ./start.sh        inicia (systemd se instalado; senao processos manuais)
#       ./start.sh stop   para
# Sem argumento de enable: o autostart de boot e controlado por
#   systemctl --user enable/disable netmonitor netmonitor-web
# (o install.sh deixa habilitado; este script so liga/desliga na hora).
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$DIR"
mkdir -p data/run logs

wait_health() {
  for _ in $(seq 1 30); do
    if curl -fsS --max-time 2 http://127.0.0.1:8787/api/latest >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  return 1
}

if [ "${1:-}" = "stop" ]; then
  if systemctl --user is-active netmonitor >/dev/null 2>&1 || systemctl --user is-active netmonitor-web >/dev/null 2>&1; then
    systemctl --user stop netmonitor netmonitor-web || true
  fi
  for pidfile in data/run/*.pid; do
    [ -f "$pidfile" ] || continue
    kill "$(cat "$pidfile")" 2>/dev/null || true
    rm -f "$pidfile"
  done
  echo "NetLens parado."
  exit 0
fi

# systemd de usuario instalado? prefere ele; senao, processos manuais.
if systemctl --user list-unit-files netmonitor-web.service >/dev/null 2>&1; then
  systemctl --user start netmonitor netmonitor-web
  echo "Servicos systemd iniciados."
else
  for pair in "netmonitor.py netmonitor" "dashboard.py dashboard"; do
    set -- $pair
    pidfile="data/run/$2.pid"
    if [ -f "$pidfile" ] && kill -0 "$(cat "$pidfile")" 2>/dev/null; then
      echo "$2 ja rodando (pid $(cat "$pidfile"))"
    else
      nohup python3 "$1" >>"logs/manual-$2.log" 2>&1 &
      echo $! >"$pidfile"
      echo "$2 iniciado (pid $!)"
    fi
  done
fi

if wait_health; then
  echo "NetLens rodando: http://127.0.0.1:8787/"
else
  echo "Aviso: dashboard nao respondeu a tempo. Veja: journalctl --user -u netmonitor-web (systemd) ou logs/manual-*.log (manual)."
fi
