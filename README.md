# Jarbas Bridge

Acesso remoto reverso para máquinas próprias, por WebSocket sobre HTTPS — sem abrir portas, sem
serviços de terceiros, sem instalar nada como serviço.

O `bridge-client` corre na máquina de destino (Windows ou Linux, utilizador normal — não precisa de
administrador) e liga-se ao `bridge-server` por WebSocket. A partir do servidor tens uma UI web com,
por dispositivo:

| Capacidade | Como |
|---|---|
| Shell (cmd/sh) | WS bidirecional, um `cmd.exe`/`/bin/sh` por sessão |
| Ficheiros | FTP embutido + navegador de ficheiros na UI |
| SSH / SFTP | servidor SSH embutido no cliente |
| WinRM | servidor WinRM embutido (Windows) |
| RDP / qualquer TCP | túnel TCP genérico (`/api/tunnel`) |
| Ecrã | duas vias: agente HTTP (JPEG) na sessão do utilizador, ou gateway VNC→WebSocket |

Sem portas de entrada em nenhuma das pontas: o cliente só faz ligações de saída (443/80).

```
[máquina A: bridge-client]  --wss-->  [bridge-server]  <--https--  [browser / agente]
        shell, FTP, SSH,                    UI, API,
        WinRM, túnel, ecrã                  registo de dispositivos
```

## Início rápido

Servidor (Linux, Go ≥ 1.22, endereço público ou túnel):

```bash
./build.sh                 # compila bridge-server, clientes linux/amd64, windows/amd64, linux/arm64
./bridge-server            # lê server-config.txt (LISTEN_WS, LISTEN_LOCAL, KEY)
```

Cliente (na máquina que queres gerir): qualquer um dos métodos abaixo.

## Instalação — todos os métodos

> Os exemplos usam `SEU-SERVIDOR` e `SEU-CAMINHO`. Substitui pelo teu host e pasta de distribuição.
> O cliente precisa de saber **onde** se ligar: `PROVISION_URL` no config.txt, ou `ENDPOINTS`/`KEY`.
> Ver [Configuração](#configuração).

**Porque não há aqui um URL pronto a copiar.** Cada operador serve os seus próprios binários
(`build.sh` gera-os) e o URL de distribuição é, na prática, uma credencial: o cliente pode obter
`KEY`/`ENDPOINTS` de um endpoint de provisionamento, e quem tiver a `KEY` controla as máquinas ligadas.
Publicar esse URL num README público seria entregar o acesso — por isso os exemplos são genéricos e o
endpoint de provisionamento deve ficar fora de páginas públicas (ver [Segurança](#segurança--ler-antes-de-expor)).

### 1. Windows — um comando (PowerShell, sem admin)

```powershell
irm https://SEU-SERVIDOR/SEU-CAMINHO/install.ps1 | iex
```

Descarrega o binário, confere o SHA-256, instala em `%LOCALAPPDATA%\BridgeClient`, cria o autorun
(tarefa agendada `BridgeClient`; se a política negar, `HKCU\...\Run`) e arranca. Se já houver cliente a
correr, a troca é feita por um script destacado com 6 s de atraso — matar o cliente mata a shell onde o
instalador corre, e sem isso o instalador morria a meio.

Knobs: `BRIDGE_TEST=1` (só descarrega e confere), `BRIDGE_NO_START=1`, `BRIDGE_BASE=<url>`.

### 2. Windows — manual

```powershell
curl.exe -L -o "$env:TEMP\bridge-client.exe" https://SEU-SERVIDOR/SEU-CAMINHO/bridge-client.exe
certutil -hashfile "$env:TEMP\bridge-client.exe" SHA256      # confere com o publicado
@"
DEVICE=nome-do-pc
ENDPOINTS=wss://SEU-SERVIDOR/bridge
KEY=<chave>
"@ | Set-Content "$env:TEMP\config.txt"
Start-Process "$env:TEMP\bridge-client.exe"                  # instala-se sozinho + autorun
```

O `bridge-client.exe` é compilado com `-H=windowsgui` (nenhuma janela). `bridge-client-visible.exe`
existe só para depuração — **não instalar**.

### 3. Windows — máquina bloqueada (sem acesso ao desktop)

Com um canal já existente (bridge antigo, RMM, tarefa agendada):

```powershell
powershell -NoProfile -Command "Invoke-WebRequest 'https://SEU-SERVIDOR/SEU-CAMINHO/bridge-client.exe' -OutFile `$env:TEMP\bc.exe; Start-Process `$env:TEMP\bc.exe"
```

Sem canal nenhum e com credenciais de administrador: `schtasks /Create /S <ip> ...`, PowerShell Remoto
(WinRM) ou PsExec, apontando ao exe descarregado. O cliente nunca precisa de admin para si próprio —
corre no perfil do utilizador e o autorun vai para `HKCU`.

### 4. Linux — um comando

```sh
curl -fsSL https://SEU-SERVIDOR/SEU-CAMINHO/install.sh | sh
```

Deteta a arquitetura (`amd64`/`arm64`), confere o SHA-256, instala em `~/.local/share/bridge`, cria
`~/.config/autostart/bridge-client.desktop` e arranca. Se já houver cliente a correr, troca destacada
com 5 s.

Knobs: `BRIDGE_TEST=1`, `BRIDGE_NO_START=1`, `BRIDGE_NO_AUTOSTART=1`, `BRIDGE_DIR=<pasta>`,
`BRIDGE_BASE=<url>`.

### 5. Linux — manual ou systemd

```bash
curl -fsSL -o /tmp/bc https://SEU-SERVIDOR/SEU-CAMINHO/bridge-client-linux-amd64
sha256sum /tmp/bc
install -m755 /tmp/bc ~/.local/share/bridge/bridge-client
~/.local/share/bridge/bridge-client        # instala-se e cria autostart
```

Serviço de utilizador (arranca sem login), `~/.config/systemd/user/bridge-client.service`:

```ini
[Unit]
Description=Bridge Client
[Service]
ExecStart=%h/.local/share/bridge/bridge-client
Restart=always
[Install]
WantedBy=default.target
```

`systemctl --user enable --now bridge-client`.

### 6. Android / Termux

```sh
curl -fsSL -o bc https://SEU-SERVIDOR/SEU-CAMINHO/bridge-client-arm64 && chmod +x bc && ./bc
```

`bridge-client-arm64` serve Termux em ARM64; existe também `bridge-client.apk` (gomobile).

### 7. Flipper Zero (BadUSB) — PC bloqueado sem canal

`flipper/jarbas_bridge_instalar.txt` escreve, como teclado, o comando de download e arranque.
Ver `flipper/LEIA-ME.txt` (regera o base64 quando o URL mudar).

### 8. macOS

O código compila para `darwin` (`procattr_unix.go`, `relaunch_unix.go`); não há binário publicado nem
fluxo testado — `go build` + método manual do Linux.

## Configuração

`config.txt`, ao lado do executável (ou em `%LOCALAPPDATA%\BridgeClient\config.txt`):

| Chave | Efeito |
|---|---|
| `DEVICE=nome` | nome na UI (default: hostname) |
| `ENDPOINTS=wss://a/bridge,wss://b/bridge` | servidores, por ordem de tentativa |
| `KEY=<chave>` | chave de autenticação |
| `PROVISION_URL=https://...` | obtém `KEY`/`ENDPOINTS` desse URL no arranque (zero config) |
| `AUTO_START=false` | não cria autorun |
| `SERVICES=false` | não anuncia FTP/SSH/WinRM |

No servidor: `server-config.txt` com `LISTEN_WS` (WS dos clientes), `LISTEN_LOCAL` (UI/API) e `KEY`.

## Segurança — ler antes de expor

- A `KEY` é a única credencial: quem a tiver controla as shells dos dispositivos. Não a publique, não a
  commite, não a meta em URLs partilhados.
- Se o servidor expõe a chave num endpoint de provisionamento público, **esse URL é a credencial**.
  Mantém-no fora de README/páginas públicas e, se puderes, atrás de VPN/tailnet.
- Prefere rede privada (WireGuard/Tailscale) ou túnel nomeado com autenticação em vez de exposição
  direta à Internet.
- Usa só em máquinas tuas ou que administras com autorização. O cliente dá shell, ficheiros, captura de
  ecrã e rato/teclado: é, por definição, uma ferramenta de administração remota.

## Desenvolvimento

```bash
go build -ldflags "-s -w" -o bridge-server server.go tunnel_server.go tunnel_ws_server.go \
  tunnel_shared.go service_ports.go keys.go

GOOS=windows GOARCH=amd64 go build -ldflags "-s -w -H=windowsgui" \
  -o bridge-client.exe client.go vfs.go ssh_server.go ftp_server.go winrm_server.go services.go \
  tunnel_client.go tunnel_shared.go procattr_windows.go relaunch_windows.go single_windows.go
```

`build.sh` faz os quatro alvos (servidor, windows GUI, windows consola para debug, linux amd64/arm64).

## Licença

MIT — ver `LICENSE`.
