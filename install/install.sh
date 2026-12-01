#!/bin/sh
# Jarbas Bridge — instalador Linux / Termux (cliente v3)
#
#   curl -fsSL https://faustino.pt/web/bridge-windows/install.sh | sh
#
# ATENCAO: preencher os SHA deste ficheiro com os dos binarios publicados.
# Instala em ~/.local/share/bridge, cria autostart (desktop) e arranca.
# Se JA houver cliente a correr, a troca e' feita por um script destacado com 5 s de
# atraso: matar o cliente mata tambem a shell onde este instalador corre (quando se
# corre por cima do proprio bridge), e sem isso a instalacao morria a meio.
#
# Knobs:  BRIDGE_TEST=1         so descarrega e confere o hash
#         BRIDGE_NO_START=1     nao arranca / nao faz a troca
#         BRIDGE_NO_AUTOSTART=1 nao cria entrada de arranque automatico
#         BRIDGE_DIR=...        outro destino
#         BRIDGE_BASE=...       outra origem dos ficheiros
set -eu

BASE=${BRIDGE_BASE:-https://SEU-SERVIDOR/SEU-CAMINHO}
DIR=${BRIDGE_DIR:-$HOME/.local/share/bridge}
TMP=${TMPDIR:-/tmp}/bridge-client.$$

say() { printf '[bridge] %s\n' "$*"; }

case "$(uname -m)" in
  x86_64|amd64)  FILE=bridge-client-linux-amd64; SHA=<sha256-do-bridge-client-linux-amd64> ;;
  aarch64|arm64) FILE=bridge-client-arm64;       SHA=<sha256-do-bridge-client-arm64> ;;
  *) say "arquitetura $(uname -m) sem binario publicado (amd64/arm64)"; exit 1 ;;
esac

check() {  # $1 = ficheiro
  if command -v sha256sum >/dev/null 2>&1; then got=$(sha256sum "$1" | cut -d' ' -f1)
  elif command -v shasum >/dev/null 2>&1; then got=$(shasum -a 256 "$1" | cut -d' ' -f1)
  elif command -v openssl >/dev/null 2>&1; then got=$(openssl dgst -sha256 "$1" | awk '{print $NF}')
  else say 'sem sha256sum/shasum/openssl para verificar o download'; exit 1; fi
  [ "$got" = "$SHA" ] || { say "hash nao confere: $got"; rm -f "$1"; exit 1; }
}

corridos() { ps -eo pid,comm 2>/dev/null | awk '$2 ~ /^bridge-client/ {print $1}' | tr '\n' ' '; }

say "origem: $BASE/$FILE"
if command -v curl >/dev/null 2>&1; then
  curl -fsSL "$BASE/$FILE?v=$(date +%s)" -o "$TMP"
else
  wget -qO "$TMP" "$BASE/$FILE?v=$(date +%s)"
fi
say "descarregado: $(wc -c < "$TMP" | tr -d ' ') bytes"
check "$TMP"
say "hash OK (sha256 $(printf '%.16s' "$SHA")...)"

if [ "${BRIDGE_TEST:-0}" = "1" ]; then say 'BRIDGE_TEST=1: parar aqui'; rm -f "$TMP"; exit 0; fi

mkdir -p "$DIR"
[ -f "$DIR/bridge-client" ] && cp -f "$DIR/bridge-client" "$DIR/bridge-client-old" 2>/dev/null || true
mv -f "$TMP" "$DIR/bridge-client.new"
chmod 755 "$DIR/bridge-client.new"

# autostart primeiro (nao mata nada)
if [ "${BRIDGE_NO_AUTOSTART:-0}" != "1" ] && [ -d "$HOME/.config" ]; then
  mkdir -p "$HOME/.config/autostart"
  cat > "$HOME/.config/autostart/bridge-client.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=Bridge Client
Exec=$DIR/bridge-client
X-GNOME-Autostart-enabled=true
Terminal=false
EOF
  say 'autostart: ~/.config/autostart/bridge-client.desktop'
fi

vivos=$(corridos)
if [ -n "$vivos" ]; then
  if [ "${BRIDGE_NO_START:-0}" = "1" ]; then
    say "BRIDGE_NO_START=1: $DIR/bridge-client.new deixado, sem troca (pids: $vivos)"
    exit 0
  fi
  say "cliente a correr (pids: $vivos): troca destacada em 5 s"
  cat > "$DIR/swap.sh" <<EOF
#!/bin/sh
sleep 5
ps -eo pid,comm | awk '\$2 ~ /^bridge-client/ {print \$1}' | xargs -r kill 2>/dev/null
sleep 1
mv -f "$DIR/bridge-client.new" "$DIR/bridge-client"
chmod 755 "$DIR/bridge-client"
cd "$DIR" && setsid nohup ./bridge-client >bridge-client.out 2>&1 &
rm -f "\$0"
EOF
  chmod 755 "$DIR/swap.sh"
  setsid sh "$DIR/swap.sh" >/dev/null 2>&1 &
  say 'feito: o cliente novo arranca dentro de ~7 s'
  exit 0
fi

mv -f "$DIR/bridge-client.new" "$DIR/bridge-client"
say "instalado em $DIR/bridge-client (nao havia cliente a correr)"
if [ "${BRIDGE_NO_START:-0}" = "1" ]; then say 'BRIDGE_NO_START=1: nao arrancado'; exit 0; fi
cd "$DIR" && setsid nohup ./bridge-client >bridge-client.out 2>&1 &
sleep 3
if [ -n "$(corridos)" ]; then say "a correr (pids: $(corridos))"; else say 'ATENCAO: o processo nao ficou a correr'; fi
[ -f "$DIR/client.log" ] && say "log: $(tail -n 1 "$DIR/client.log")"
say 'estado: https://player.faustino.pt/rede'
