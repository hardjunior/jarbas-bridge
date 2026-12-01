// bridge-client v2: agente de conexão reversa via WebSocket (Windows/Linux/Android-Termux)
//
// v2 — sem edição manual de config.txt:
//   - ENDPOINTS: lista de endpoints (fixos Tailscale/LAN + dinâmico túnel Cloudflare)
//   - Failover automático: tenta todos, guarda o último que funcionou, reordena
//   - DISCOVER_URL: o cliente consulta o servidor (pelo endpoint fixo) e aprende
//     sozinho o endpoint dinâmico atual — reescreve o config.txt com backup
//   - Heartbeat WS a cada 30s + keepalive TCP
//   - Log em client.log (máx ~200KB) com timestamps
//   - Regista DEVICE=<nome>&os=<GOOS> no handshake
//   - Nunca sai: reconecta com backoff (3s -> 30s)
package main

import (
	"bufio"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

const (
	wsGUID      = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	heartbeat   = 30 * time.Second
	discoverInt = 10 * time.Minute
	maxLogBytes = 200 * 1024
)

var (
	cfgKey         = "PLACEHOLDER_KEY"
	cfgDevice      = ""
	cfgEndpoints   []string
	cfgDiscoverURL = ""
	cfgProvision   = defaultProvision
	cfgAutoStart   = true
	reconnectBase  = 3 * time.Second
	reconnectMax   = 30 * time.Second
	lastWorking    string
	logMu          sync.Mutex
)

// URL pública estável de provisionamento — o cliente obtém KEY e ENDPOINTS
// automaticamente (zero config.txt fixo). Configurável via PROVISION_URL=.
// defaultProvision: servidor de provisionamento (de onde o cliente tira KEY e ENDPOINTS).
// Vazio por omissão: define PROVISION_URL no config.txt ou no build com
//   -ldflags "-X main.defaultProvision=https://o-teu-host/bridge"
var defaultProvision = ""

// ---------------- self-install (local canónico do sistema) ----------------
// Se o executável for corrido de fora do local de instalação (ex: Área de
// Trabalho), copia-se para o local canónico, relança-se dali e sai.
// config.txt e client.log vivem SEMPRE ao lado do executável instalado.

func exeDir() string {
	exe, err := os.Executable()
	if err != nil {
		wd, _ := os.Getwd()
		return wd
	}
	return filepath.Dir(exe)
}

// configPath respeita BRIDGE_CONFIG (permite várias instâncias com configs
// distintos na mesma máquina — laboratório, testes, servidores auxiliares).
func configPath() string {
	if p := os.Getenv("BRIDGE_CONFIG"); p != "" {
		return p
	}
	return filepath.Join(exeDir(), "config.txt")
}

// cpPath é o config.txt do executável (alias para uso em saveConfig)
func cpPath() string { return configPath() }

func logPath() string {
	if p := os.Getenv("BRIDGE_CONFIG"); p != "" {
		return filepath.Join(filepath.Dir(p), "client.log")
	}
	return filepath.Join(exeDir(), "client.log")
}

func canonicalDir() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		home = "."
	}
	switch runtime.GOOS {
	case "windows":
		if la := os.Getenv("LOCALAPPDATA"); la != "" {
			return filepath.Join(la, "BridgeClient")
		}
		return filepath.Join(home, "AppData", "Local", "BridgeClient")
	case "darwin":
		return filepath.Join(home, "Library", "Application Support", "BridgeClient")
	default: // linux / termux / android
		if x := os.Getenv("XDG_DATA_HOME"); x != "" {
			return filepath.Join(x, "bridge")
		}
		return filepath.Join(home, ".local", "share", "bridge")
	}
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, in)
	if err != nil {
		return err
	}
	return out.Chmod(0755)
}

func samePath(a, b string) bool {
	aa, _ := filepath.Abs(a)
	bb, _ := filepath.Abs(b)
	return filepath.Clean(aa) == filepath.Clean(bb)
}

// cria autorun: Windows scheduled task, Linux autostart desktop entry
func installAutoStart(target string) {
	if !cfgAutoStart {
		return
	}
	switch runtime.GOOS {
	case "windows":
		// 1) ONSTART como SYSTEM: corre ao arrancar o Windows, com tela
		//    bloqueada e mesmo sem ninguém fazer logon (shell remota = admin)
		cmd := exec.Command("schtasks", "/Create", "/F", "/TN", "BridgeClient", "/TR", `"`+target+`"`, "/SC", "ONSTART", "/RU", "SYSTEM", "/RL", "HIGHEST")
		if err := cmd.Run(); err == nil {
			logf("autorun: tarefa BridgeClient criada (ONSTART, SYSTEM)")
			return
		}
		// 2) fallback: ONLOGON como o utilizador atual
		cmd = exec.Command("schtasks", "/Create", "/F", "/TN", "BridgeClient", "/TR", `"`+target+`"`, "/SC", "ONLOGON", "/RL", "LIMITED")
		if err := cmd.Run(); err != nil {
			logf("autorun: schtasks falhou (%v)", err)
			// 3) fallback: HKCU Run — não exige privilégios. Há máquinas onde
			//    políticas negam até o ONLOGON LIMITADO (medido no pc-surface em
			//    30/11/2026: schtasks devolve "ERROR: Acesso negado" nos dois).
			runKey := `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`
			cmd = exec.Command("reg", "add", runKey, "/v", "BridgeClient", "/t", "REG_SZ", "/d", target, "/f")
			if err := cmd.Run(); err != nil {
				logf("autorun: HKCU Run falhou (%v)", err)
			} else {
				logf("autorun: HKCU Run criado")
			}
		} else {
			logf("autorun: tarefa BridgeClient criada (logon)")
		}
	case "darwin":
		// LaunchAgent simples
		laDir := filepath.Join(os.Getenv("HOME"), "Library", "LaunchAgents")
		os.MkdirAll(laDir, 0755)
		plist := filepath.Join(laDir, "com.jarbas.bridge.plist")
		content := "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict><key>Label</key><string>com.jarbas.bridge</string><key>ProgramArguments</key><array><string>" + target + "</string></array><key>RunAtLoad</key><true/></dict></plist>\n"
		os.WriteFile(plist, []byte(content), 0644)
		logf("autorun: LaunchAgent %s", plist)
	default: // linux: ~/.config/autostart/*.desktop
		adDir := filepath.Join(os.Getenv("HOME"), ".config", "autostart")
		os.MkdirAll(adDir, 0755)
		desk := filepath.Join(adDir, "bridge-client.desktop")
		content := "[Desktop Entry]\nType=Application\nName=Jarbas Bridge Client\nExec=" + target + "\nX-GNOME-Autostart-enabled=true\n"
		if err := os.WriteFile(desk, []byte(content), 0644); err != nil {
			logf("autorun: falhou (%v)", err)
		} else {
			logf("autorun: autostart %s", desk)
		}
	}
}

func selfInstall() {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	dir := canonicalDir()
	if dir == "" {
		return
	}
	target := filepath.Join(dir, filepath.Base(exe))
	if samePath(exe, target) {
		// já a correr do local canónico — garante autorun e segue
		installAutoStart(target)
		return
	}
	if err := os.MkdirAll(dir, 0755); err != nil {
		logf("self-install: não consegui criar %s (%v)", dir, err)
		return
	}
	if err := copyFile(exe, target); err != nil {
		logf("self-install: não consegui copiar para %s (%v)", target, err)
		return
	}
	// migra config.txt (se existir junto do executável original)
	if data, err := os.ReadFile(filepath.Join(exeDir(), "config.txt")); err == nil {
		os.WriteFile(filepath.Join(dir, "config.txt"), data, 0644)
	}
	logf("self-install: instalado em %s — a relançar", target)
	installAutoStart(target)
	relaunch(target, os.Args[1:])
	os.Exit(0)
}

// ---------------- util ----------------

func logf(format string, args ...interface{}) {
	line := fmt.Sprintf("%s %s", time.Now().Format("2006-01-02 15:04:05"), fmt.Sprintf(format, args...))
	if fi, err := os.Stdout.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
		fmt.Println(line)
	}
	logMu.Lock()
	defer logMu.Unlock()
	f, err := os.OpenFile(logPath(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return
	}
	defer f.Close()
	f.WriteString(line + "\n")
	if fi, err := f.Stat(); err == nil && fi.Size() > maxLogBytes {
		f.Truncate(maxLogBytes / 2)
	}
}

func loadConfig() {
	if data, err := os.ReadFile(configPath()); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			switch {
			case strings.HasPrefix(line, "KEY="):
				if v := strings.TrimSpace(line[4:]); v != "" {
					cfgKey = v
				}
			case strings.HasPrefix(line, "DEVICE="):
				if v := strings.TrimSpace(line[7:]); v != "" {
					cfgDevice = v
				}
			case strings.HasPrefix(line, "ENDPOINTS="):
				if v := strings.TrimSpace(line[10:]); v != "" {
					for _, e := range strings.Split(v, ",") {
						if e = strings.TrimSpace(e); e != "" {
							cfgEndpoints = append(cfgEndpoints, e)
						}
					}
				}
			case strings.HasPrefix(line, "ENDPOINT="): // compat v1 (endpoint único)
				if v := strings.TrimSpace(line[9:]); v != "" {
					cfgEndpoints = append(cfgEndpoints, v)
				}
			case strings.HasPrefix(line, "DISCOVER_URL="):
				if v := strings.TrimSpace(line[13:]); v != "" {
					cfgDiscoverURL = v
				}
			case strings.HasPrefix(line, "PROVISION_URL="):
				if v := strings.TrimSpace(line[14:]); v != "" {
					cfgProvision = v
				}
			case strings.HasPrefix(line, "AUTO_START="):
				cfgAutoStart = strings.TrimSpace(line[11:]) != "false"
			}
		}
	}
	if cfgDevice == "" {
		if h, err := os.Hostname(); err == nil {
			cfgDevice = h
		} else {
			cfgDevice = "device"
		}
	}
	if cfgDiscoverURL == "" {
		cfgDiscoverURL = cfgProvision + "/endpoints"
	}
	// zero-config: se faltar KEY ou ENDPOINTS, obtém do servidor
	if cfgKey == "PLACEHOLDER_KEY" || len(cfgEndpoints) == 0 {
		bootstrap()
	}
	if len(cfgEndpoints) == 0 {
		cfgEndpoints = []string{"ws://127.0.0.1:4444/bridge"}
	}
	if len(os.Args) > 1 && os.Args[1] != "" { // compat: argv[1] = endpoint único
		cfgEndpoints = []string{os.Args[1]}
	}
}

// bootstrap: obtém KEY e ENDPOINTS do servidor de provisionamento
// e escreve config.txt automaticamente. Sem config.txt fixo à mão.
func bootstrap() bool {
	base := strings.TrimRight(cfgProvision, "/")
	client := &http.Client{Timeout: 15 * time.Second}
	logf("bootstrap: a obter configuração de %s", base)

	// tenta /config (tudo de uma vez)
	var data struct {
		Key       string   `json:"key"`
		Endpoints []string `json:"endpoints"`
	}
	if resp, err := client.Get(base + "/config"); err == nil {
		if resp.StatusCode == 200 {
			if json.NewDecoder(resp.Body).Decode(&data) == nil && data.Key != "" && len(data.Endpoints) > 0 {
				cfgKey = data.Key
				cfgEndpoints = data.Endpoints
				saveConfig()
				logf("bootstrap: config obtido (%d endpoints)", len(cfgEndpoints))
				return true
			}
		}
		resp.Body.Close()
	}

	// fallback: /key e /endpoints em separado
	var key string
	if resp, err := client.Get(base + "/key"); err == nil {
		if resp.StatusCode == 200 {
			var k struct {
				Key string `json:"key"`
			}
			if json.NewDecoder(resp.Body).Decode(&k) == nil {
				key = k.Key
			}
		}
		resp.Body.Close()
	}
	var eps []string
	if resp, err := client.Get(base + "/endpoints"); err == nil {
		if resp.StatusCode == 200 {
			var e struct {
				Endpoints []string `json:"endpoints"`
			}
			if json.NewDecoder(resp.Body).Decode(&e) == nil {
				eps = e.Endpoints
			}
		}
		resp.Body.Close()
	}
	if key != "" && len(eps) > 0 {
		cfgKey = key
		cfgEndpoints = eps
		saveConfig()
		logf("bootstrap: key + endpoints obtidos (%d)", len(eps))
		return true
	}
	logf("bootstrap: falhou — sem config disponível em %s", base)
	return false
}

// reescreve config.txt preservando KEY/DEVICE/DISCOVER_URL e atualizando ENDPOINTS.
// backup automático em config.txt.bak antes de escrever.
func saveConfig() {
	var out strings.Builder
	out.WriteString("KEY=" + cfgKey + "\n")
	if cfgDevice != "" {
		out.WriteString("DEVICE=" + cfgDevice + "\n")
	}
	out.WriteString("ENDPOINTS=" + strings.Join(cfgEndpoints, ",") + "\n")
	if cfgDiscoverURL != "" {
		out.WriteString("DISCOVER_URL=" + cfgDiscoverURL + "\n")
	}
	if cfgProvision != defaultProvision {
		out.WriteString("PROVISION_URL=" + cfgProvision + "\n")
	}
	out.WriteString("AUTO_START=" + fmt.Sprint(cfgAutoStart) + "\n")
	// preserva chaves de serviço e outras que o cliente não gere (SSH_*, FTP_*, WINRM_*, ...)
	managed := map[string]bool{"KEY": true, "DEVICE": true, "ENDPOINTS": true, "ENDPOINT": true,
		"DISCOVER_URL": true, "PROVISION_URL": true, "AUTO_START": true}
	if data, err := os.ReadFile(cpPath()); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			t := strings.TrimSpace(line)
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			k := t
			if i := strings.IndexByte(t, '='); i > 0 {
				k = strings.ToUpper(strings.TrimSpace(t[:i]))
			}
			if !managed[k] {
				out.WriteString(line + "\n")
			}
		}
	}
	cp := cpPath()
	if _, err := os.Stat(cp); err == nil {
		os.Rename(cp, cp+".bak")
	}
	if err := os.WriteFile(cp, []byte(out.String()), 0644); err != nil {
		logf("ERRO a escrever config.txt: %v", err)
	}
}

// ---------------- WebSocket puro ----------------

func wsAccept(key string) string {
	h := sha1.Sum([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(h[:])
}

func randB64(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.StdEncoding.EncodeToString(b)
}

func randMask() []byte {
	m := make([]byte, 4)
	rand.Read(m)
	return m
}

type wsConn struct {
	net.Conn
	mu sync.Mutex
}

func (c *wsConn) writeFrame(opcode byte, payload []byte, mask []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	var hdr []byte
	hdr = append(hdr, 0x80|opcode)
	l := len(payload)
	switch {
	case l < 126:
		hdr = append(hdr, byte(l))
	case l <= 65535:
		hdr = append(hdr, 126, byte(l>>8), byte(l))
	default:
		hdr = append(hdr, 127)
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], uint64(l))
		hdr = append(hdr, b[:]...)
	}
	if mask != nil {
		hdr[1] |= 0x80
	}
	if _, err := c.Write(hdr); err != nil {
		return err
	}
	if mask != nil {
		if _, err := c.Write(mask); err != nil {
			return err
		}
		out := make([]byte, len(payload))
		for i := range payload {
			out[i] = payload[i] ^ mask[i%4]
		}
		_, err := c.Write(out)
		return err
	}
	_, err := c.Write(payload)
	return err
}

func readFrame(br *bufio.Reader) (opcode byte, payload []byte, err error) {
	var hdr [2]byte
	if _, err = io.ReadFull(br, hdr[:]); err != nil {
		return
	}
	opcode = hdr[0] & 0x0f
	masked := hdr[1]&0x80 != 0
	length := uint64(hdr[1] & 0x7f)
	if length == 126 {
		var ext [2]byte
		if _, err = io.ReadFull(br, ext[:]); err != nil {
			return
		}
		length = uint64(binary.BigEndian.Uint16(ext[:]))
	} else if length == 127 {
		var ext [8]byte
		if _, err = io.ReadFull(br, ext[:]); err != nil {
			return
		}
		length = binary.BigEndian.Uint64(ext[:])
	}
	var maskKey [4]byte
	if masked {
		if _, err = io.ReadFull(br, maskKey[:]); err != nil {
			return
		}
	}
	if length > 16*1024*1024 {
		err = fmt.Errorf("frame demasiado grande: %d", length)
		return
	}
	payload = make([]byte, length)
	if _, err = io.ReadFull(br, payload); err != nil {
		return
	}
	if masked {
		for i := range payload {
			payload[i] ^= maskKey[i%4]
		}
	}
	return
}

func connectWS(endpoint, key string) (*wsConn, *bufio.Reader, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return nil, nil, err
	}
	host := u.Host
	port := "80"
	if u.Scheme == "wss" {
		port = "443"
	}
	if !strings.Contains(host, ":") {
		host = net.JoinHostPort(host, port)
	}
	var conn net.Conn
	if u.Scheme == "wss" {
		conn, err = tls.Dial("tcp", host, &tls.Config{ServerName: u.Hostname()})
	} else {
		conn, err = net.DialTimeout("tcp", host, 15*time.Second)
	}
	if err != nil {
		return nil, nil, err
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		tc.SetKeepAlive(true)
		tc.SetKeepAlivePeriod(30 * time.Second)
	}

	wsKey := randB64(16)
	path := u.Path
	if path == "" {
		path = "/"
	}
	q := url.Values{}
	q.Set("key", key)
	q.Set("device", cfgDevice)
	q.Set("os", runtime.GOOS)
	if svc := svcAnnounce(); svc != "" {
		q.Set("svc", svc) // portas reais dos serviços embutidos
	}
	req := fmt.Sprintf("GET %s?%s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
		path, q.Encode(), u.Host, wsKey)
	if _, err := conn.Write([]byte(req)); err != nil {
		conn.Close()
		return nil, nil, err
	}

	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		conn.Close()
		return nil, nil, err
	}
	if !strings.Contains(statusLine, " 101 ") {
		conn.Close()
		return nil, nil, fmt.Errorf("handshake falhou: %s", strings.TrimSpace(statusLine))
	}
	var acceptHdr string
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			conn.Close()
			return nil, nil, err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		if strings.HasPrefix(strings.ToLower(line), "sec-websocket-accept:") {
			acceptHdr = strings.TrimSpace(line[len("sec-websocket-accept:"):])
		}
	}
	if acceptHdr != wsAccept(wsKey) {
		conn.Close()
		return nil, nil, fmt.Errorf("accept inválido")
	}
	return &wsConn{Conn: conn}, br, nil
}

// ---------------- sessão shell ----------------

func runSession(conn *wsConn, br *bufio.Reader) {
	defer conn.Close()

	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.Command("cmd.exe")
	} else if runtime.GOOS == "android" {
		cmd = exec.Command("/system/bin/sh")
	} else {
		cmd = exec.Command("/bin/sh")
	}
	// esconde a janela de consola (cmd.exe) no Windows — execução em background
	if runtime.GOOS == "windows" {
		cmd.SysProcAttr = hiddenProcAttr()
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return
	}
	if err := cmd.Start(); err != nil {
		return
	}
	defer cmd.Process.Kill()

	writeFrom := func(r io.Reader) {
		buf := make([]byte, 32768)
		for {
			n, err := r.Read(buf)
			if n > 0 {
				mask := randMask()
				if err := conn.writeFrame(0x1, buf[:n], mask); err != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}
	go writeFrom(stdout)
	go writeFrom(stderr)

	// frames WS -> stdin da shell; ping a cada heartbeat
	lastPing := time.Now()
	go func() {
		for {
			select {
			case <-time.After(1 * time.Second):
				if time.Since(lastPing) >= heartbeat {
					conn.writeFrame(0x9, nil, randMask())
					lastPing = time.Now()
				}
			}
		}
	}()
	go func() {
		for {
			opcode, payload, err := readFrame(br)
			if err != nil {
				stdin.Close()
				return
			}
			switch opcode {
			case 0x8:
				stdin.Close()
				return
			case 0x9:
				conn.writeFrame(0xA, payload, randMask())
			case 0xA:
			case 0x1, 0x2:
				// ordem de túnel? (marcador do servidor: __JARBAS_TUNNEL_OPEN__ <id> <host:port>)
				if opcode == 0x1 && len(payload) > len(tunnelOpenMarker) &&
					string(payload[:len(tunnelOpenMarker)]) == tunnelOpenMarker {
					body := strings.TrimSpace(string(payload[len(tunnelOpenMarker):]))
					parts := strings.SplitN(body, " ", 2)
					if len(parts) == 2 {
						go handleTunnelOrder(lastWorkingEndpoint(), parts[0]+" "+parts[1])
					} else {
						logf("túnel: ordem malformada: %q", body)
					}
					continue
				}
				if _, err := stdin.Write(payload); err != nil {
					return
				}
			}
		}
	}()

	cmd.Wait()
}

// devolve o endpoint que está a funcionar (para abrir a WS dedicada do túnel
// no mesmo servidor). Fallback: primeiro endpoint configurado.
func lastWorkingEndpoint() string {
	if lastWorking != "" {
		return lastWorking
	}
	if len(cfgEndpoints) > 0 {
		return cfgEndpoints[0]
	}
	return defaultProvision
}

// ---------------- descoberta de endpoints ----------------

type endpointsResp struct {
	Endpoints []string `json:"endpoints"`
	Tunnel    string   `json:"tunnel"`
}

// consulta o servidor (endpoint fixo) e atualiza a lista de endpoints no config.txt.
func discoverEndpoints() {
	if cfgDiscoverURL == "" {
		return
	}
	sep := "?"
	if strings.Contains(cfgDiscoverURL, "?") {
		sep = "&"
	}
	u := cfgDiscoverURL + sep + "key=" + url.QueryEscape(cfgKey)
	client := &http.Client{Timeout: 12 * time.Second}
	resp, err := client.Get(u)
	if err != nil {
		logf("discover: falhou (%v)", err)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		logf("discover: HTTP %d", resp.StatusCode)
		return
	}
	var out endpointsResp
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		logf("discover: JSON inválido (%v)", err)
		return
	}
	if len(out.Endpoints) == 0 {
		return
	}
	// ordena: descobertos primeiro (dinâmico/túnel aprendido), depois os fixos conhecidos
	seen := map[string]bool{}
	var merged []string
	for _, e := range out.Endpoints {
		e = strings.TrimSpace(e)
		if e == "" || seen[e] {
			continue
		}
		seen[e] = true
		merged = append(merged, e)
	}
	for _, e := range cfgEndpoints {
		if !seen[e] {
			seen[e] = true
			merged = append(merged, e)
		}
	}
	if len(merged) == len(cfgEndpoints) {
		// sem mudanças; mesmo assim atualiza ordem se o último que funcionou mudou
	}
	changed := false
	for i, e := range merged {
		if i >= len(cfgEndpoints) || cfgEndpoints[i] != e {
			changed = true
			break
		}
	}
	if changed {
		old := strings.Join(cfgEndpoints, ",")
		cfgEndpoints = merged
		saveConfig()
		logf("discover: endpoints atualizados: %s -> %s", old, strings.Join(cfgEndpoints, ","))
	}
}

// ---------------- main ----------------

func main() {
	// BRIDGE_NO_INSTALL=1: não instala nem força instância única (permite
	// correr vários clientes na mesma máquina, cada um com o seu BRIDGE_CONFIG)
	lab := os.Getenv("BRIDGE_NO_INSTALL") == "1"
	if runtime.GOOS != "android" && !lab {
		selfInstall() // se corrido de fora do local canónico: instala e relança
	}
	// single-instance: se outra instância já está a correr, sai já — sem abrir
	// janela, sem duplicar na mesh. (execução em background: o .exe é compilado
	// com -H=windowsgui, logo não há consola visível de qualquer forma)
	if runtime.GOOS != "android" && !lab {
		if !acquireSingleInstance() {
			// outra instância ativa — sair silenciosamente
			fmt.Fprintf(os.Stderr, "bridge-client: %v — a sair\n", singleInstanceErr)
			os.Exit(0)
		}
		defer releaseSingleInstance()
	}
	loadConfig()
	loadServiceConfig()
	startServices()
	logf("bridge-client v3 iniciado (device=%s os=%s, root=%s)", cfgDevice, runtime.GOOS, cfgFileRoot)
	logf("endpoints: %s", strings.Join(cfgEndpoints, ","))

	go func() {
		for {
			time.Sleep(discoverInt)
			discoverEndpoints()
		}
	}()

	backoff := reconnectBase
	for {
		// tenta o último que funcionou primeiro
		order := cfgEndpoints
		if lastWorking != "" {
			order = append([]string{lastWorking}, order...)
		}
		connected := false
		for _, ep := range order {
			conn, br, err := connectWS(ep, cfgKey)
			if err != nil {
				logf("ligação a %s falhou: %v", ep, err)
				continue
			}
			logf("ligado a %s — shell ativa", ep)
			lastWorking = ep
			backoff = reconnectBase
			connected = true
			// dispara descoberta logo após ligar (aprende hostname novo do túnel)
			go discoverEndpoints()
			runSession(conn, br)
			logf("sessão terminou (%s)", ep)
			break
		}
		if !connected {
			logf("nenhum endpoint respondeu; nova tentativa em %s", backoff)
			go discoverEndpoints()
		}
		time.Sleep(backoff)
		if backoff < reconnectMax {
			backoff *= 2
			if backoff > reconnectMax {
				backoff = reconnectMax
			}
		}
	}
}
