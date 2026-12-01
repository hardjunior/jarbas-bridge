package main

// WS dedicada de túnel: o client liga-se a /bridge-tunnel?id=<id> e o server
// faz pipe bidirecional entre essa WS e a conn local do operador (pendingTuns).

import (
	"net/http"
	"time"
)

func handleTunnelWS(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("key") != cfgKey {
		http.Error(w, "unauthorized", http.StatusForbidden)
		return
	}
	id := q.Get("id")
	tunPendingMu.Lock()
	pt := pendingTuns[id]
	tunPendingMu.Unlock()
	if pt == nil {
		http.Error(w, "túnel desconhecido", http.StatusNotFound)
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
	brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n")
	brw.Flush()

	ws := &wsConn{Conn: conn}
	select {
	case <-pt.ready:
		// já sinalizado; não bloquear
	default:
		close(pt.ready) // avisa serveTunnelConn que o client chegou
	}
	defer func() {
		ws.writeFrame(0x8, nil, nil)
		pt.conn.Close()
		tunPendingMu.Lock()
		delete(pendingTuns, id)
		tunPendingMu.Unlock()
	}()

	// WS -> conn local
	done := make(chan struct{})
	defer close(done)
	go func() {
		// usa o reader do hijack: bytes que chegaram colados ao handshake já
		// estão no buffer do brw e perder-se-iam num bufio novo (dados presos)
		br := brw.Reader
		for {
			select {
			case <-done:
				return
			default:
			}
			conn.SetReadDeadline(time.Now().Add(90 * time.Second))
			opcode, payload, err := readFrame(br)
			if err != nil {
				pt.conn.Close()
				return
			}
			switch opcode {
			case 0x8:
				pt.conn.Close()
				return
			case 0x9:
				ws.writeFrame(0xA, payload, nil)
			case 0x2, 0x1:
				if _, err := pt.conn.Write(payload); err != nil {
					pt.conn.Close()
					return
				}
			}
		}
	}()

	// conn local -> WS
	buf := make([]byte, 32768)
	for {
		n, err := pt.conn.Read(buf)
		if n > 0 {
			if werr := ws.writeFrame(0x2, buf[:n], nil); werr != nil {
				break
			}
		}
		if err != nil {
			break
		}
	}
}
