// bridge-server v3: relay de conexões reversas + API de gestão + UI web
//
// v2 — gestão sem intervenção manual:
//   - Registo de dispositivos (device, os, ip, desde) — /api/devices
//   - /api/endpoints: devolve endpoints fixos (Tailscale/LAN) + túnel dinâmico
//     aprendido automaticamente do Host header dos clientes
//   - /api/exec: executa comandos num dispositivo à escolha e devolve output
//     (execução remota via web — autorun/executar apps incluído)
//   - /api/tailscale: estado da mesh Tailscale (tailscale status --json)
//   - UI web embebida (ui.html) em / e /ui — gestão de rede + consola
//   - Listener WS em 0.0.0.0 por defeito (Tailscale/LAN diretos) + túnel
//   - Operador local (nc/python) mantido para compatibilidade
package main

import (
	"bufio"
	"context"
	"crypto/sha1"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

//go:embed ui.html
var uiHTML []byte

const (
	defaultListenWS    = "0.0.0.0:4444"
	defaultListenLocal = "127.0.0.1:4445"
	defaultKey         = "PLACEHOLDER_KEY"
	wsGUID             = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	execMaxTimeout     = 120
)

var (
	cfgListenWS    = defaultListenWS
	cfgListenLocal = defaultListenLocal
	cfgKey         = defaultKey
	cfgTunnelHost  = ""         // override manual; senão aprende do Host header
	cfgAdvertise   = []string{} // endpoints extra para anunciar (ex: wss://SEU-SERVIDOR/rede/bridge)
	cfgAutoKeyPub  = false      // AUTO_KEY_PUBLIC=true → /api/key devolve a chave em qualquer rede (risco)
	cfgSvcHost     = ""         // SERVICE_LISTEN: interface das portas de serviço (default 127.0.0.1)
	reg            = newRegistry()
	namesFile      = "devices.json"
	nameMu         sync.Mutex
	nameOverrides  = map[string]string{} // device real -> nome amigável (persistido)
	notasFile      = "notas.json"
	notasMu        sync.Mutex
	notas          = map[string]nota{} // device real -> anotações do técnico (persistido)
	muralFile      = "mural.json"
	muralMu        sync.Mutex
	downloadDir    = "" // DIR_DOWNLOAD: pasta com os binários do cliente (default: ../entrega)
)

type muralPost struct {
	ID        string   `json:"id"`
	Titulo    string   `json:"titulo"`
	Descricao string   `json:"descricao"`
	Tags      []string `json:"tags"`
	Data      string   `json:"data"`
	Autor     string   `json:"autor"`
}

// nota: anotações do técnico por dispositivo (credenciais de acesso, avisos,
// link do ecrã remoto). Persistidas em notas.json, indexadas pelo nome real.
type nota struct {
	Texto      string `json:"texto"`
	Link       string `json:"link"`
	Atualizado string `json:"atualizado"`
}

// ---------------- sessão / registo ----------------

type session struct {
	id       string
	device   string
	os       string
	ip       string
	since    time.Time
	lastSeen time.Time
	conn     *wsConn
	br       *bufio.Reader
	frames   chan []byte
	wsDead   chan struct{}
	mu       sync.Mutex // serializa busy + attach
	busy     bool
	lastCmd  time.Time
	services map[string][2]string // "ssh" -> {porta, ""}; "ftp" -> {ctrl, dados}
}

type registry struct {
	mu       sync.Mutex
	sessions []*session
	readyCh  chan *session // sessões livres à espera de operador
}

func newRegistry() *registry {
	return &registry{readyCh: make(chan *session, 128)}
}

func (r *registry) add(s *session) {
	r.mu.Lock()
	// dedup por device: se este device já tem sessão (antiga/duplicada),
	// remove-a — a ligação mais recente vence. Evita devices duplicados na mesh
	// quando um cliente antigo ainda está vivo (ex: processo em Temp).
	keep := r.sessions[:0]
	for _, x := range r.sessions {
		if x != s && strings.EqualFold(strings.TrimSpace(x.device), strings.TrimSpace(s.device)) {
			// sessão antiga do mesmo device: marcar como morta (o leitor WS dela
			// vai sair sozinho) e não a manter no registo
			if x.conn != nil {
				x.conn.Close()
			}
			continue
		}
		keep = append(keep, x)
	}
	r.sessions = keep
	r.sessions = append(r.sessions, s)
	r.mu.Unlock()
	select {
	case r.readyCh <- s:
	default:
	}
}

func (r *registry) remove(s *session) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i, x := range r.sessions {
		if x == s {
			r.sessions = append(r.sessions[:i], r.sessions[i+1:]...)
			break
		}
	}
}

func (r *registry) list() []*session {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]*session, len(r.sessions))
	copy(out, r.sessions)
	return out
}

func (r *registry) find(device string) *session {
	r.mu.Lock()
	defer r.mu.Unlock()
	device = strings.ToLower(strings.TrimSpace(device))
	for _, s := range r.sessions {
		if strings.ToLower(s.device) == device || strings.ToLower(displayName(s.device)) == device {
			return s
		}
	}
	// prefix match
	for _, s := range r.sessions {
		if strings.HasPrefix(strings.ToLower(s.device), device) || strings.HasPrefix(strings.ToLower(displayName(s.device)), device) {
			return s
		}
	}
	return nil
}

// ---------------- nomes amigáveis (devices.json) ----------------

func loadNames() {
	if data, err := os.ReadFile(namesFile); err == nil {
		nameMu.Lock()
		if json.Unmarshal(data, &nameOverrides) == nil {
		}
		nameMu.Unlock()
	}
}

func saveNames() {
	nameMu.Lock()
	defer nameMu.Unlock()
	data, _ := json.MarshalIndent(nameOverrides, "", "  ")
	os.WriteFile(namesFile, data, 0644)
}

func displayName(device string) string {
	nameMu.Lock()
	defer nameMu.Unlock()
	if n, ok := nameOverrides[device]; ok && n != "" {
		return n
	}
	return device
}

// realDevice: se o nome dado for um nome amigável, devolve o nome real do registo
func realDevice(name string) string {
	nameMu.Lock()
	defer nameMu.Unlock()
	for dev, disp := range nameOverrides {
		if strings.EqualFold(disp, name) {
			return dev
		}
	}
	return name
}

// ---------------- anotações por dispositivo (notas.json) ----------------

func loadNotas() {
	if data, err := os.ReadFile(notasFile); err == nil {
		notasMu.Lock()
		if json.Unmarshal(data, &notas) == nil {
			// ok
		}
		notasMu.Unlock()
	}
}

func saveNotas() {
	notasMu.Lock()
	defer notasMu.Unlock()
	data, _ := json.MarshalIndent(notas, "", "  ")
	os.WriteFile(notasFile, data, 0644)
}

func getNota(device string) nota {
	notasMu.Lock()
	defer notasMu.Unlock()
	return notas[device]
}

// apiNotas: GET lista tudo · POST {device,texto,link} grava · DELETE ?device= apaga
func apiNotas(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		var body struct {
			Device string `json:"device"`
			Texto  string `json:"texto"`
			Link   string `json:"link"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, 400, map[string]string{"erro": "JSON inválido"})
			return
		}
		dev := strings.TrimSpace(body.Device)
		if dev == "" {
			writeJSON(w, 400, map[string]string{"erro": "falta device"})
			return
		}
		dev = realDevice(dev)
		texto := strings.TrimRight(body.Texto, "\r\n")
		link := strings.TrimSpace(body.Link)
		notasMu.Lock()
		if texto == "" && link == "" {
			delete(notas, dev)
		} else {
			notas[dev] = nota{Texto: texto, Link: link, Atualizado: time.Now().Format(time.RFC3339)}
		}
		notasMu.Unlock()
		saveNotas()
		writeJSON(w, 200, map[string]interface{}{"ok": true, "nota": getNota(dev)})
	case http.MethodDelete:
		dev := realDevice(strings.TrimSpace(r.URL.Query().Get("device")))
		if dev == "" {
			writeJSON(w, 400, map[string]string{"erro": "falta device"})
			return
		}
		notasMu.Lock()
		delete(notas, dev)
		notasMu.Unlock()
		saveNotas()
		writeJSON(w, 200, map[string]bool{"ok": true})
	default:
		notasMu.Lock()
		copia := make(map[string]nota, len(notas))
		for k, v := range notas {
			copia[k] = v
		}
		notasMu.Unlock()
		writeJSON(w, 200, copia)
	}
}

// ---------------- proxy do ecrã remoto (transporte = túnel) ----------------

var (
	ecraMu sync.Mutex
	ecraTr = map[string]*http.Transport{}
)

// ecraTransport devolve um Transport que dialoga com o agente de ecrã do device
// através da WS de túnel (uma ligação TCP lógica por dial).
func ecraTransport(device string) *http.Transport {
	ecraMu.Lock()
	defer ecraMu.Unlock()
	if t, ok := ecraTr[device]; ok {
		return t
	}
	t := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return tunnelConn(device, "5901")
		},
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     60 * time.Second,
	}
	ecraTr[device] = t
	return t
}

// ---------------- auto-key (rede de confiança) ----------------

func isTrustedIP(ip string) bool {
	if host, _, err := net.SplitHostPort(ip); err == nil {
		ip = host
	}
	ip = strings.Trim(ip, "[]")
	p := net.ParseIP(ip)
	if p == nil {
		return false
	}
	if p.IsLoopback() {
		return true
	}
	if p4 := p.To4(); p4 != nil {
		if p4[0] == 192 && p4[1] == 168 {
			return true // LAN
		}
		if p4[0] == 100 && p4[1] >= 64 && p4[1] <= 127 {
			return true // CGNAT/Tailscale
		}
		if p4[0] == 10 {
			return true // rede 10.x (double NAT)
		}
	}
	return false
}

func apiKey(w http.ResponseWriter, r *http.Request) {
	ip := r.RemoteAddr
	// quando chega via proxy (player/cloudflared), o peer é 127.0.0.1 e o
	// Cf-Connecting-Ip (Cloudflare) ou X-Forwarded-For tem o IP real
	if strings.HasPrefix(ip, "127.") || strings.HasPrefix(ip, "[::1]") {
		if cip := r.Header.Get("Cf-Connecting-Ip"); cip != "" {
			ip = cip
		} else if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			ip = strings.Split(xff, ",")[0]
		}
	}
	if !cfgAutoKeyPub && !isTrustedIP(ip) {
		http.Error(w, "auto-key indisponível fora da rede de confiança", http.StatusForbidden)
		return
	}
	writeJSON(w, 200, map[string]string{"key": cfgKey})
}

// apiConfig: bootstrap de 1 chamada para clientes zero-config
func apiConfig(w http.ResponseWriter, r *http.Request) {
	eps := fixedEndpoints()
	tunnelMu.Lock()
	t := cfgTunnelHost
	if t == "" {
		t = learnedTunnel
	}
	tunnelMu.Unlock()
	writeJSON(w, 200, map[string]interface{}{
		"key":       cfgKey,
		"endpoints": eps,
		"ws":        "/bridge",
		"tunnel":    t,
		"versao":    "bridge-server v3",
	})
}

func apiRename(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	device := strings.TrimSpace(q.Get("device"))
	name := strings.TrimSpace(q.Get("name"))
	if device == "" || name == "" {
		writeJSON(w, 400, map[string]string{"erro": "faltam device e name"})
		return
	}
	real := realDevice(device)
	nameMu.Lock()
	nameOverrides[real] = name
	nameMu.Unlock()
	saveNames()
	// atualiza sessões ativas
	for _, s := range reg.list() {
		if s.device == real {
			s.device = name
		}
	}
	writeJSON(w, 200, map[string]interface{}{"ok": true, "device": real, "name": name})
}

// ---------------- mural ----------------

func loadMural() []muralPost {
	muralMu.Lock()
	defer muralMu.Unlock()
	if data, err := os.ReadFile(muralFile); err == nil {
		var out []muralPost
		if json.Unmarshal(data, &out) == nil {
			return out
		}
	}
	return []muralPost{}
}

func saveMural(posts []muralPost) {
	muralMu.Lock()
	defer muralMu.Unlock()
	data, _ := json.MarshalIndent(posts, "", "  ")
	os.WriteFile(muralFile, data, 0644)
}

func apiMuralList(w http.ResponseWriter, r *http.Request) {
	posts := loadMural()
	sort.Slice(posts, func(i, j int) bool { return posts[i].Data > posts[j].Data })
	writeJSON(w, 200, posts)
}

func apiMuralAdd(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Titulo    string   `json:"titulo"`
		Descricao string   `json:"descricao"`
		Tags      []string `json:"tags"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, 400, map[string]string{"erro": "JSON inválido"})
		return
	}
	body.Titulo = strings.TrimSpace(body.Titulo)
	if body.Titulo == "" {
		writeJSON(w, 400, map[string]string{"erro": "falta titulo"})
		return
	}
	id := fmt.Sprintf("%d", time.Now().UnixNano()%1000000000)
	post := muralPost{
		ID:        id,
		Titulo:    body.Titulo,
		Descricao: strings.TrimSpace(body.Descricao),
		Tags:      body.Tags,
		Data:      time.Now().Format(time.RFC3339),
		Autor:     "rede",
	}
	posts := append(loadMural(), post)
	saveMural(posts)
	writeJSON(w, 200, post)
}

func apiMuralDel(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		writeJSON(w, 400, map[string]string{"erro": "falta id"})
		return
	}
	posts := loadMural()
	var out []muralPost
	for _, p := range posts {
		if p.ID != id {
			out = append(out, p)
		}
	}
	saveMural(out)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// ---------------- download do cliente ----------------

func apiDownloadList(w http.ResponseWriter, r *http.Request) {
	dir := downloadDir
	if dir == "" {
		dir = filepath.Join(filepath.Dir(os.Args[0]), "..", "entrega")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		writeJSON(w, 500, map[string]string{"erro": err.Error()})
		return
	}
	var out []map[string]interface{}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		fi, _ := e.Info()
		out = append(out, map[string]interface{}{
			"name": e.Name(),
			"size": fi.Size(),
			"mod":  fi.ModTime().Format(time.RFC3339),
		})
	}
	writeJSON(w, 200, out)
}

func apiDownloadFile(w http.ResponseWriter, r *http.Request) {
	dir := downloadDir
	if dir == "" {
		dir = filepath.Join(filepath.Dir(os.Args[0]), "..", "entrega")
	}
	name := filepath.Base(r.URL.Path) // só o nome do ficheiro (sem traversal)
	fp := filepath.Join(dir, name)
	if _, err := os.Stat(fp); err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Disposition", "attachment; filename="+name)
	http.ServeFile(w, r, fp)
}

// ---------------- config ----------------

func loadConfig() {
	if data, err := os.ReadFile("config.txt"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			switch {
			case strings.HasPrefix(line, "LISTEN_WS="):
				if v := strings.TrimSpace(line[10:]); v != "" {
					cfgListenWS = v
				}
			case strings.HasPrefix(line, "LISTEN_LOCAL="):
				if v := strings.TrimSpace(line[13:]); v != "" {
					cfgListenLocal = v
				}
			case strings.HasPrefix(line, "KEY="):
				if v := strings.TrimSpace(line[4:]); v != "" {
					cfgKey = v
				}
			case strings.HasPrefix(line, "TUNNEL_HOST="):
				if v := strings.TrimSpace(line[12:]); v != "" {
					cfgTunnelHost = v
				}
			case strings.HasPrefix(line, "ADVERTISE_EXTRA="):
				if v := strings.TrimSpace(line[16:]); v != "" {
					for _, e := range strings.Split(v, ",") {
						if e = strings.TrimSpace(e); e != "" {
							cfgAdvertise = append(cfgAdvertise, e)
						}
					}
				}
			case strings.HasPrefix(line, "AUTO_KEY_PUBLIC="):
				cfgAutoKeyPub = strings.TrimSpace(line[16:]) == "true"
			case strings.HasPrefix(line, "SERVICE_LISTEN="):
				if v := strings.TrimSpace(line[15:]); v != "" {
					cfgSvcHost = v
				}
			case strings.HasPrefix(line, "DIR_DOWNLOAD="):
				if v := strings.TrimSpace(line[13:]); v != "" {
					downloadDir = v
				}
			}
		}
	}
}

// ---------------- WebSocket (igual v1) ----------------

func wsAccept(key string) string {
	h := sha1.Sum([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(h[:])
}

type wsConn struct {
	net.Conn
	mu sync.Mutex
}

func frameHeader(opcode byte, payloadLen int, masked bool) []byte {
	hdr := []byte{0x80 | opcode}
	l := payloadLen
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
	if masked {
		hdr[1] |= 0x80
	}
	return hdr
}

func (c *wsConn) writeFrame(opcode byte, payload []byte, mask []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, err := c.Write(frameHeader(opcode, len(payload), mask != nil)); err != nil {
		return err
	}
	if mask != nil {
		out := make([]byte, len(payload))
		for i := range payload {
			out[i] = payload[i] ^ mask[i%4]
		}
		if _, err := c.Write(mask); err != nil {
			return err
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

// ---------------- attach operador a sessão ----------------

// attachOperator liga um ReadWriter (operador TCP, pipe do /api/exec, etc.)
// à sessão: comandos do rw -> WS; frames WS -> rw. Termina quando o rw fecha
// ou o cliente morre. Devolve quando termina.
func attachOperator(s *session, rw io.ReadWriter) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 32768)
		for {
			n, err := rw.Read(buf)
			if n > 0 {
				if err := s.conn.writeFrame(0x1, buf[:n], nil); err != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	for {
		select {
		case <-s.wsDead:
			if c, ok := rw.(io.Closer); ok {
				c.Close()
			}
			return
		case <-done:
			return
		case p := <-s.frames:
			if _, err := rw.Write(p); err != nil {
				return
			}
		}
	}
}

// ---------------- handshake WS ----------------

func handleWS(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	// aceita a chave principal e as chaves criadas na UI — cada máquina pode ter
	// a sua, revogável sem tocar nas outras nem no config
	if !keyValid(q.Get("key")) {
		http.Error(w, "unauthorized", http.StatusForbidden)
		return
	}
	// túnel pela mesma rota do shell: proxies por caminho (player /rede/bridge)
	// só deixam passar upgrades neste path — o cliente pede ?tunnel=<id>.
	if tid := q.Get("tunnel"); tid != "" {
		r2 := r.Clone(r.Context())
		r2.URL.RawQuery = "key=" + q.Get("key") + "&id=" + tid
		handleTunnelWS(w, r2)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "no hijack", http.StatusInternalServerError)
		return
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		return
	}

	accept := wsAccept(r.Header.Get("Sec-WebSocket-Key"))
	fmt.Fprintf(brw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", accept)
	brw.Flush()

	// aprende hostname do túnel dinâmico a partir do Host header
	learnTunnelHost(r.Host)

	ws := &wsConn{Conn: conn}
	s := &session{
		id:       fmt.Sprintf("%d", time.Now().UnixNano()),
		device:   q.Get("device"),
		os:       q.Get("os"),
		ip:       conn.RemoteAddr().String(),
		since:    time.Now(),
		lastSeen: time.Now(),
		conn:     ws,
		br:       brw.Reader,
		frames:   make(chan []byte, 4096),
		wsDead:   make(chan struct{}),
		services: parseSvc(q.Get("svc")),
	}
	if s.device == "" {
		s.device = "desconhecido"
	}
	fmt.Printf("[ws %s] cliente '%s' (%s) ligado\n", conn.RemoteAddr(), s.device, s.os)
	reg.add(s)
	defer func() {
		reg.remove(s)
		fmt.Printf("[ws %s] cliente '%s' desligou\n", conn.RemoteAddr(), s.device)
	}()

	// leitor WS permanente
	go func() {
		for {
			conn.SetReadDeadline(time.Now().Add(90 * time.Second)) // ping do cliente a cada 30s; 90s sem frames = morto
			opcode, payload, err := readFrame(brw.Reader)
			if err != nil {
				close(s.wsDead)
				return
			}
			s.lastSeen = time.Now()
			switch opcode {
			case 0x8:
				close(s.wsDead)
				return
			case 0x9:
				ws.writeFrame(0xA, payload, nil)
			case 0xA:
			case 0x1, 0x2:
				select {
				case s.frames <- payload:
				case <-s.wsDead:
					return
				}
			}
		}
	}()

	// sessão fica disponível para operadores/exec
	select {
	case reg.readyCh <- s:
	default:
	}
	<-s.wsDead
}

// ---------------- aprendizado do túnel ----------------

var tunnelMu sync.Mutex
var learnedTunnel = ""

func learnTunnelHost(host string) {
	if cfgTunnelHost != "" {
		return
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return
	}
	host = strings.Split(host, ":")[0]
	if strings.Contains(host, "trycloudflare.com") {
		tunnelMu.Lock()
		learnedTunnel = host
		tunnelMu.Unlock()
	}
}

// ---------------- endpoints fixos (Tailscale/LAN) ----------------

func fixedEndpoints() []string {
	var out []string
	// endpoints anunciados extra primeiro (ex: público estável)
	out = append(out, cfgAdvertise...)
	// MagicDNS: tailscale status --json -> Self.DNSName
	if b, err := exec.Command("tailscale", "status", "--json").Output(); err == nil {
		var ts struct {
			Self struct {
				DNSName      string   `json:"DNSName"`
				TailscaleIPs []string `json:"TailscaleIPs"`
			} `json:"Self"`
		}
		if json.Unmarshal(b, &ts) == nil {
			if dns := strings.TrimSuffix(ts.Self.DNSName, "."); dns != "" {
				out = append(out, "ws://"+dns+":4444/bridge")
			}
			for _, ip := range ts.Self.TailscaleIPs {
				if strings.Contains(ip, ":") {
					continue // só IPv4 para simplicidade
				}
				out = append(out, "ws://"+ip+":4444/bridge")
			}
		}
	}
	// LAN
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok {
				ip := ipn.IP
				if ip4 := ip.To4(); ip4 != nil && ip4[0] == 192 {
					out = append(out, "ws://"+ip4.String()+":4444/bridge")
				}
			}
		}
	}
	// túnel aprendido/override
	tunnelMu.Lock()
	t := cfgTunnelHost
	if t == "" {
		t = learnedTunnel
	}
	tunnelMu.Unlock()
	if t != "" {
		out = append(out, "wss://"+t+"/bridge")
	}
	// dedup
	seen := map[string]bool{}
	var dedup []string
	for _, e := range out {
		if !seen[e] {
			seen[e] = true
			dedup = append(dedup, e)
		}
	}
	return dedup
}

// ---------------- API ----------------

func apiAuth(r *http.Request) bool {
	return keyValid(requestKey(r))
}

func writeJSON(w http.ResponseWriter, code int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func apiEndpoints(w http.ResponseWriter, r *http.Request) {
	eps := fixedEndpoints()
	writeJSON(w, 200, map[string]interface{}{
		"endpoints": eps,
		"tunnel":    func() string { tunnelMu.Lock(); defer tunnelMu.Unlock(); return learnedTunnel }(),
		"fixed": eps[:len(eps)-func() int {
			if len(eps) > 0 && strings.Contains(eps[len(eps)-1], "trycloudflare.com") {
				return 1
			}
			return 0
		}()],
	})
}

func apiDevices(w http.ResponseWriter, r *http.Request) {
	type dev struct {
		ID       string `json:"id"`
		Device   string `json:"device"`
		Real     string `json:"real"`
		OS       string `json:"os"`
		IP       string `json:"ip"`
		Since    string `json:"since"`
		LastSeen string `json:"last_seen"`
		Busy     bool   `json:"busy"`
		Nota     string              `json:"nota"`
		Link     string              `json:"link"`
		Services map[string][]string `json:"services"`
	}
	var out = []dev{}
	for _, s := range reg.list() {
		s.mu.Lock()
		b := s.busy
		s.mu.Unlock()
		n := getNota(s.device)
		sv := map[string][]string{}
		for nome, portas := range s.services {
			if portas[0] != "" {
				sv[nome] = []string{portas[0], portas[1]}
			}
		}
		out = append(out, dev{s.id, displayName(s.device), s.device, s.os, s.ip, s.since.Format(time.RFC3339), s.lastSeen.Format(time.RFC3339), b, n.Texto, n.Link, sv})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Device < out[j].Device })
	writeJSON(w, 200, out)
}

func apiExec(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	device := strings.TrimSpace(q.Get("device"))
	cmd := strings.TrimSpace(q.Get("cmd"))
	if device == "" || cmd == "" {
		writeJSON(w, 400, map[string]string{"erro": "faltam device e cmd"})
		return
	}
	timeout := 10
	if v := q.Get("timeout"); v != "" {
		var t int
		if _, err := fmt.Sscanf(v, "%d", &t); err == nil && t > 0 {
			timeout = t
		}
	}
	if timeout > execMaxTimeout {
		timeout = execMaxTimeout
	}

	s := reg.find(device)
	if s == nil {
		writeJSON(w, 404, map[string]string{"erro": "dispositivo não ligado: " + device})
		return
	}
	s.mu.Lock()
	if s.busy {
		s.mu.Unlock()
		writeJSON(w, 409, map[string]string{"erro": "dispositivo ocupado (outra sessão/exec)"})
		return
	}
	s.busy = true
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.busy = false
		s.mu.Unlock()
		select {
		case reg.readyCh <- s:
		default:
		}
	}()

	// pipe local: um lado é o "operador", o outro é o executor
	serverSide, clientSide := net.Pipe()
	defer serverSide.Close()
	defer clientSide.Close()

	go attachOperator(s, clientSide)

	token := fmt.Sprintf("__JARBAS_END_%d__", time.Now().UnixNano()%100000000)
	nl := "\n"
	if s.os == "windows" {
		nl = "\r\n"
	}
	full := cmd + nl + "echo " + token + nl

	done := make(chan []byte, 1)
	go func() {
		var buf []byte
		tmp := make([]byte, 4096)
		for {
			n, err := serverSide.Read(tmp)
			if n > 0 {
				buf = append(buf, tmp[:n]...)
				if strings.Contains(string(buf), token) {
					break
				}
				if len(buf) > 4*1024*1024 {
					break
				}
			}
			if err != nil {
				break
			}
		}
		done <- buf
	}()

	serverSide.Write([]byte(full))

	var output []byte
	select {
	case output = <-done:
	case <-time.After(time.Duration(timeout) * time.Second):
		writeJSON(w, 504, map[string]string{"erro": "timeout após " + fmt.Sprint(timeout) + "s", "cmd": cmd})
		return
	}

	text := string(output)
	if i := strings.Index(text, token); i >= 0 {
		text = text[:i]
	}
	text = strings.TrimSpace(text)
	writeJSON(w, 200, map[string]interface{}{"device": s.device, "os": s.os, "cmd": cmd, "output": text})
}

func apiTailscale(w http.ResponseWriter, r *http.Request) {
	b, err := exec.Command("tailscale", "status", "--json").Output()
	if err != nil {
		writeJSON(w, 502, map[string]string{"erro": "tailscale indisponível: " + err.Error()})
		return
	}
	var raw map[string]interface{}
	if err := json.Unmarshal(b, &raw); err != nil {
		writeJSON(w, 502, map[string]string{"erro": "JSON inválido do tailscale"})
		return
	}
	writeJSON(w, 200, raw)
}

func apiStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]interface{}{
		"versao":    "bridge-server v3",
		"devices":   len(reg.list()),
		"endpoints": fixedEndpoints(),
		"tunnel":    func() string { tunnelMu.Lock(); defer tunnelMu.Unlock(); return learnedTunnel }(),
		"operador":  cfgListenLocal,
		"ws_listen": cfgListenWS,
		"http_port": "4444",
	})
}

// ---------------- operador local (compat) ----------------

func acceptLoop() {
	ln, err := net.Listen("tcp", cfgListenLocal)
	if err != nil {
		fmt.Fprintln(os.Stderr, "erro ao escutar local:", err)
		os.Exit(1)
	}
	fmt.Printf("bridge-server: operador escuta em %s\n", cfgListenLocal)
	for {
		c, err := ln.Accept()
		if err != nil {
			continue
		}
		go func(conn net.Conn) {
			s := <-reg.readyCh
			s.mu.Lock()
			s.busy = true
			s.mu.Unlock()
			fmt.Printf("[op] operador ligado a '%s'\n", s.device)
			attachOperator(s, conn)
			s.mu.Lock()
			s.busy = false
			s.mu.Unlock()
			select {
			case reg.readyCh <- s:
			default:
			}
			conn.Close()
			fmt.Printf("[op] sessão com '%s' terminou\n", s.device)
		}(c)
	}
}

// parseSvc lê "ssh:2222,ftp:2121:2122,winrm:5985" anunciado pelo cliente.
func parseSvc(s string) map[string][2]string {
	out := map[string][2]string{}
	for _, part := range strings.Split(s, ",") {
		kv := strings.Split(strings.TrimSpace(part), ":")
		if len(kv) < 2 || kv[0] == "" || kv[1] == "" {
			continue
		}
		var e [2]string
		e[0] = kv[1]
		if len(kv) > 2 {
			e[1] = kv[2]
		}
		out[strings.ToLower(kv[0])] = e
	}
	return out
}

// logfSrv escreve uma linha de log do servidor com hora (stdout + server.log).
func logfSrv(format string, args ...interface{}) {
	line := fmt.Sprintf("%s %s", time.Now().Format("15:04:05"), fmt.Sprintf(format, args...))
	fmt.Println(line)
	if f, err := os.OpenFile("server.log", os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644); err == nil {
		f.WriteString(line + "\n")
		f.Close()
	}
}

// ---------------- main ----------------

func main() {
	loadConfig()
	loadKeys()
	loadNames()
	loadNotas()
	mux := http.NewServeMux()
	mux.HandleFunc("/bridge", handleWS)
	mux.HandleFunc("/api/endpoints", func(w http.ResponseWriter, r *http.Request) {
		// público: lista de servidores não é segredo (necessário para bootstrap zero-config)
		apiEndpoints(w, r)
	})
	mux.HandleFunc("/api/devices", func(w http.ResponseWriter, r *http.Request) {
		if !apiAuth(r) {
			http.Error(w, "unauthorized", http.StatusForbidden)
			return
		}
		apiDevices(w, r)
	})
	mux.HandleFunc("/api/exec", func(w http.ResponseWriter, r *http.Request) {
		if !apiAuth(r) {
			http.Error(w, "unauthorized", http.StatusForbidden)
			return
		}
		apiExec(w, r)
	})
	mux.HandleFunc("/api/tailscale", func(w http.ResponseWriter, r *http.Request) {
		if !apiAuth(r) {
			http.Error(w, "unauthorized", http.StatusForbidden)
			return
		}
		apiTailscale(w, r)
	})
	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		if !apiAuth(r) {
			http.Error(w, "unauthorized", http.StatusForbidden)
			return
		}
		apiStatus(w, r)
	})
	// auto-key: GET sem auth — devolve a chave apenas dentro da rede de confiança
	mux.HandleFunc("/api/key", apiKey)
	// bootstrap zero-config: GET sem auth — devolve key+endpoints de uma vez
	mux.HandleFunc("/api/config", apiConfig)
	mux.HandleFunc("/api/rename", func(w http.ResponseWriter, r *http.Request) {
		if !apiAuth(r) {
			http.Error(w, "unauthorized", http.StatusForbidden)
			return
		}
		apiRename(w, r)
	})
	mux.HandleFunc("/api/notas", func(w http.ResponseWriter, r *http.Request) {
		if !apiAuth(r) {
			http.Error(w, "unauthorized", http.StatusForbidden)
			return
		}
		apiNotas(w, r)
	})
	// ecrã remoto servido pela própria bridge: /ecra/<device>/... → porta 5901
	// do agente no device, através da WS de túnel. Sem depender de cloudflared.
	mux.HandleFunc("/ecra/", func(w http.ResponseWriter, r *http.Request) {
		if !apiAuth(r) {
			http.Error(w, "unauthorized", http.StatusForbidden)
			return
		}
		rest := strings.TrimPrefix(r.URL.Path, "/ecra/")
		if rest == "" {
			http.Error(w, "falta device: /ecra/<device>/", http.StatusBadRequest)
			return
		}
		dev, sub := rest, "/"
		if i := strings.Index(rest, "/"); i >= 0 {
			dev, sub = rest[:i], rest[i:]
		}
		// sem barra final os caminhos relativos da página resolvem mal
		if sub == "/" && !strings.HasSuffix(r.URL.Path, "/") {
			target := r.URL.Path + "/"
			if r.URL.RawQuery != "" {
				target += "?" + r.URL.RawQuery
			}
			http.Redirect(w, r, target, http.StatusFound)
			return
		}
		real := realDevice(dev)
		if reg.find(real) == nil {
			http.Error(w, "dispositivo não ligado: "+dev, http.StatusNotFound)
			return
		}
		// injeta o token do agente (guardado no link das anotações) quando o
		// pedido não traz ?t= — assim o atalho /ecra/<device>/ só precisa da key
		if r.URL.Query().Get("t") == "" {
			if n := getNota(real); n.Link != "" {
				if uu, err := url.Parse(n.Link); err == nil {
					if t := uu.Query().Get("t"); t != "" {
						q := r.URL.Query()
						q.Set("t", t)
						r.URL.RawQuery = q.Encode()
					}
				}
			}
		}
		rp := &httputil.ReverseProxy{
			Director: func(req *http.Request) {
				req.URL.Scheme = "http"
				req.URL.Host = "127.0.0.1:5901"
				req.URL.Path = sub
				req.Host = "127.0.0.1:5901"
			},
			Transport: ecraTransport(real),
			ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
				http.Error(w, "ecrã indisponível: "+err.Error(), http.StatusBadGateway)
			},
		}
		rp.ServeHTTP(w, r)
	})
	mux.HandleFunc("/api/mural", func(w http.ResponseWriter, r *http.Request) {
		if !apiAuth(r) {
			http.Error(w, "unauthorized", http.StatusForbidden)
			return
		}
		switch r.Method {
		case "POST":
			apiMuralAdd(w, r)
		case "DELETE":
			apiMuralDel(w, r)
		default:
			apiMuralList(w, r)
		}
	})
	mux.HandleFunc("/api/download", func(w http.ResponseWriter, r *http.Request) {
		apiDownloadList(w, r)
	})
	mux.HandleFunc("/api/download/", func(w http.ResponseWriter, r *http.Request) {
		apiDownloadFile(w, r)
	})
	// túnel TCP (RDP, etc.): abre porta local e encaminha para um device
	mux.HandleFunc("/api/tunnel", func(w http.ResponseWriter, r *http.Request) {
		if !apiAuth(r) {
			http.Error(w, "unauthorized", http.StatusForbidden)
			return
		}
		apiTunnel(w, r)
	})
	// gestão de chaves de acesso
	mux.HandleFunc("/api/keys", apiKeys)
	// serviços de acesso por dispositivo (SSH, FTP, WinRM, RDP)
	mux.HandleFunc("/api/service", apiService)
	mux.HandleFunc("/api/services", apiServices)
	mux.HandleFunc("/api/service/stop", apiServiceStop)
	// WS dedicada de túnel (client liga-se aqui com ?id=)
	mux.HandleFunc("/bridge-tunnel", func(w http.ResponseWriter, r *http.Request) {
		handleTunnelWS(w, r)
	})
	// UI: página carrega sem key, pede a key no browser
	mux.HandleFunc("/ui", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(uiHTML)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/ui", http.StatusFound)
			return
		}
		http.NotFound(w, r)
	})

	srv := &http.Server{Addr: cfgListenWS, Handler: mux}
	fmt.Printf("bridge-server v3: WS/API a escutar em %s (operador %s)\n", cfgListenWS, cfgListenLocal)
	go acceptLoop()
	if err := srv.ListenAndServe(); err != nil {
		fmt.Fprintln(os.Stderr, "erro no servidor HTTP:", err)
		os.Exit(1)
	}
}
