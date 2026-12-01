# Jarbas Bridge — instalador Windows (cliente v3, sem janela)
#
#   irm https://faustino.pt/web/bridge-windows/install.ps1 | iex
#
# Instala em %LOCALAPPDATA%\BridgeClient, garante autorun e arranca.
# Se JA houver cliente a correr, a troca e' feita por um script destacado com 6 s de
# atraso: matar o cliente mata tambem a shell do bridge onde este instalador corre,
# e sem isso o instalador morria a meio da copia (aconteceu em pc-torre, 01/12).
#
# Knobs:  $env:BRIDGE_TEST='1'      so descarrega e confere o hash
#         $env:BRIDGE_NO_START='1'  nao arranca / nao faz a troca
#         $env:BRIDGE_BASE='...'    outra pasta de downloads
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$BASE = if ($env:BRIDGE_BASE) { $env:BRIDGE_BASE } else { 'https://SEU-SERVIDOR/SEU-CAMINHO' }
$FILE = 'bridge-client.exe'
$SHA  = '<sha256-do-bridge-client.exe>'   # atualizar em cada release
$dest = Join-Path $env:LOCALAPPDATA 'BridgeClient'
$dst  = Join-Path $dest 'bridge-client.exe'
$new  = Join-Path $dest 'bridge-client.new.exe'
$tmp  = Join-Path $env:TEMP 'bridge-client.new.exe'

function Say($t) { Write-Host "[bridge] $t" }

# concatenacao explicita: "$BASE/$FILE?v=..." e' ambiguo para o parser do PowerShell
$url = $BASE + '/' + $FILE + '?v=' + [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
Say "origem: $url"
try { Invoke-WebRequest -Uri $url -OutFile $tmp -UseBasicParsing }
catch { throw "falhou o download de $url : $($_.Exception.Message)" }

$size = (Get-Item $tmp).Length
$hash = (Get-FileHash -Algorithm SHA256 -Path $tmp).Hash.ToLower()
Say ("descarregado: {0:N0} bytes" -f $size)
if ($hash -ne $SHA) { Remove-Item $tmp -Force; throw "hash nao confere: $hash (esperado $SHA)" }
Say "hash OK (sha256 $($SHA.Substring(0,16))...)"

if ($env:BRIDGE_TEST -eq '1') { Remove-Item $tmp -Force; Say 'BRIDGE_TEST=1: parar aqui (nada instalado)'; return }

New-Item -ItemType Directory -Force -Path $dest | Out-Null
Copy-Item $tmp $new -Force
Remove-Item $tmp -Force

# autorun: tarefa agendada; se a politica negar, HKCU\...\Run (sem admin)
$taskOk = $false
schtasks /create /tn BridgeClient /tr "`"$dst`"" /sc onlogon /rl LIMITED /f 2>$null | Out-Null
if ($LASTEXITCODE -eq 0) { $taskOk = $true; Say 'autorun: tarefa agendada BridgeClient' }
if (-not $taskOk) {
    Set-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'BridgeClient' -Value "`"$dst`""
    Say 'autorun: HKCU\...\Run\BridgeClient (schtasks negado pela politica)'
}

# "-like": instalacoes antigas deixaram "bridge-client (1).exe" e o nome do
# processo herda o do ficheiro — Get-Process -Name 'bridge-client' falharia.
$running = Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'bridge-client*' }

if ($env:BRIDGE_NO_START -eq '1') {
    Say 'BRIDGE_NO_START=1: ficheiro .new deixado, sem troca'
} elseif (-not $running) {
    Move-Item $new $dst -Force
    Say "instalado em $dst (nao havia cliente a correr)"
    Start-Process -FilePath $dst -WindowStyle Hidden
    Start-Sleep -Seconds 3
    $p = Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'bridge-client*' }
    if ($p) { Say "a correr: pid $($p.Id -join ',')" } else { Say 'ATENCAO: o processo nao ficou a correr' }
} else {
    if (Test-Path $dst) { Copy-Item $dst (Join-Path $dest 'bridge-client-old.exe') -Force -ErrorAction SilentlyContinue }
    Say "cliente em execucao (pid $($running.Id -join ',')): troca destacada em 6 s"
    $tpl = @'
@echo off
timeout /t 6 /nobreak >nul
powershell -NoProfile -Command "Get-Process | Where-Object { $_.Name -like 'bridge-client*' } | Stop-Process -Force" >nul 2>&1
timeout /t 2 /nobreak >nul
copy /y "@NEW@" "@DST@" >nul
del /q "@NEW@" >nul 2>&1
start "" "@DST@"
del "%~f0"
'@
    $swap = Join-Path $env:TEMP 'bridge-swap.cmd'
    Set-Content -Path $swap -Encoding ASCII -Value ($tpl.Replace('@NEW@', $new).Replace('@DST@', $dst))
    Start-Process -WindowStyle Hidden -FilePath 'cmd.exe' -ArgumentList '/c', "`"$swap`""
    Say 'feito: o cliente novo arranca dentro de ~8 s (esta janela pode fechar)'
}

$log = Join-Path $dest 'client.log'
if (Test-Path $log) { Say ('log: ' + (Get-Content $log -Tail 1)) }
Say 'estado: https://player.faustino.pt/rede'
