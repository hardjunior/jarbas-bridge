package main

// Túnel TCP (ex: RDP 3389) através do bridge.
//
// Fluxo:
//  1. Operador pede /api/tunnel?device=X&remote=3389&listen=:13389
//  2. O server abre um listener TCP na porta local (0.0.0.0 por defeito)
//  3. Quando o operador liga (ex: mstsc -> host:13389), o server avisa o
//     client desse device com o marcador __JARBAS_TUNNEL_OPEN__ <id> <host:port>
//  4. O client abre uma WS dedicada em /bridge-tunnel?id=<id> e liga TCP ao
//     destino remoto (ex: 127.0.0.1:3389 no device)
//  5. O server faz pipe bidirecional: conn local (operador) <-> WS do túnel
//
// O canal shell principal NÃO é afetado: os dados do túnel viajam numa WS
// separada com frames binários (opcode 0x2).

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

type pendingTunnel struct {
	id     string
	device string
	conn   net.Conn // conn local do operador (mstsc) à espera da WS do client
	ready  chan struct{}
}

var (
	tunPendingMu sync.Mutex
	pendingTuns  = map[string]*pendingTunnel{} // id -> túnel à espera da WS do client
	tunIDSeq     uint64
)

func newTunnelID() string {
	tunPendingMu.Lock()
	tunIDSeq++
	id := fmt.Sprintf("t%d_%d_%s", time.Now().UnixNano()%1000000, tunIDSeq, randToken(3))
	tunPendingMu.Unlock()
	return id
}

func randToken(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// tunnelConn devolve uma ligação bidirecional (via WS do túnel) à porta do device.
func tunnelConn(device, remote string) (net.Conn, error) {
	if reg.find(device) == nil {
		return nil, fmt.Errorf("dispositivo não ligado: %s", device)
	}
	a, b := net.Pipe()
	go serveTunnelConn(b, device, remote)
	return a, nil
}

// apiTunnel: GET /api/tunnel?device=X&remote=3389&listen=:13389
// Abre um listener e responde logo; as ligações aceites são despachadas
// para serveTunnelConn em background.
func apiTunnel(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	device := strings.TrimSpace(q.Get("device"))
	remote := strings.TrimSpace(q.Get("remote"))
	if remote == "" {
		remote = "3389"
	}
	listenAddr := strings.TrimSpace(q.Get("listen"))
	if listenAddr == "" {
		listenAddr = ":13389"
	}
	if !strings.Contains(listenAddr, ":") {
		listenAddr = ":" + listenAddr
	}
	if device == "" {
		writeJSON(w, 400, map[string]string{"erro": "falta device"})
		return
	}
	s := reg.find(device)
	if s == nil {
		writeJSON(w, 404, map[string]string{"erro": "dispositivo não ligado: " + device})
		return
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		writeJSON(w, 500, map[string]string{"erro": "listen " + listenAddr + ": " + err.Error()})
		return
	}
	go apiTunnelListen(ln, device, remote)
	writeJSON(w, 200, map[string]string{"status": "a escutar", "listen": ln.Addr().String(), "remote": remote, "device": device})
}

// apiTunnelListen: aceita ligações e despacha cada uma como túnel.
func apiTunnelListen(ln net.Listener, device, remote string) {
	defer ln.Close()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go serveTunnelConn(conn, device, remote)
	}
}

// serveTunnelConn: liga uma conn local do operador ao client do device.
// Envia a ordem ao client (WS shell) e espera que ele abra a WS dedicada.
// ATENÇÃO: em caso de sucesso a conn passa a ser do handleTunnelWS (que a fecha
// no fim) — fechá-la aqui mataria o túnel com a ligação já estabelecida.
func serveTunnelConn(local net.Conn, device, remote string) {
	s := reg.find(device)
	if s == nil {
		local.Close()
		return
	}
	id := newTunnelID()
	pt := &pendingTunnel{id: id, device: device, conn: local, ready: make(chan struct{})}
	tunPendingMu.Lock()
	pendingTuns[id] = pt
	tunPendingMu.Unlock()

	// envia ordem ao client pela WS shell — o client reconhece o marcador e
	// abre a WS dedicada (ver client.go: handleTunnelOrder)
	s.mu.Lock()
	if s.conn != nil {
		s.conn.writeFrame(0x1, []byte(tunnelOpenMarker+" "+id+" "+remote+"\n"), nil)
	}
	s.mu.Unlock()

	// espera o client abrir a WS dedicada (tunnelWSBridge fecha ready no fim)
	select {
	case <-pt.ready:
		// sucesso: a conn pertence agora ao handleTunnelWS
		return
	case <-time.After(30 * time.Second):
		tunPendingMu.Lock()
		delete(pendingTuns, id)
		tunPendingMu.Unlock()
		local.Close()
	}
}
