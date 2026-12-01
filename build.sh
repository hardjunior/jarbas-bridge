#!/bin/bash
# build.sh — compila servidor e clientes.
#
# Os ficheiros são passados explicitamente ao go build porque cliente e
# servidor vivem no mesmo diretório (dois package main) e `go build .` não os
# distingue. Cada alvo leva só os ficheiros de implementação do seu SO.
set -e
cd "$(dirname "$0")"

SERVER_SRC="server.go tunnel_server.go tunnel_ws_server.go tunnel_shared.go service_ports.go keys.go"
CLIENT_BASE="client.go vfs.go ssh_server.go ftp_server.go winrm_server.go services.go tunnel_client.go tunnel_shared.go"
UNIX_IMPL="procattr_unix.go relaunch_unix.go single_unix.go"
WIN_IMPL="procattr_windows.go relaunch_windows.go single_windows.go"

export GOFLAGS=-mod=mod
mkdir -p entrega

echo "==> servidor (linux/amd64)"
go build -ldflags "-s -w" -o bridge-server-new $SERVER_SRC

echo "==> cliente linux/amd64"
go build -ldflags "-s -w" -o entrega/bridge-client-linux-amd64 $CLIENT_BASE $UNIX_IMPL

echo "==> cliente windows/amd64 (silencioso)"
GOOS=windows GOARCH=amd64 go build -ldflags "-s -w -H=windowsgui" -o entrega/bridge-client.exe $CLIENT_BASE $WIN_IMPL

echo "==> cliente windows/amd64 (visível, debug)"
GOOS=windows GOARCH=amd64 go build -ldflags "-s -w" -o entrega/bridge-client-visible.exe $CLIENT_BASE $WIN_IMPL

echo "==> cliente linux/arm64"
GOOS=linux GOARCH=arm64 go build -ldflags "-s -w" -o entrega/bridge-client-arm64 $CLIENT_BASE $UNIX_IMPL

ls -la entrega/bridge-client* bridge-server-new
