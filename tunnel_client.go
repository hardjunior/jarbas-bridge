package main

// Lado client do túnel TCP: quando o server envia __JARBAS_TUNNEL_OPEN__ <id> <host:port>
// pela WS shell, o client:
//  1. liga TCP ao destino (ex: 127.0.0.1:3389 no próprio device)
//  2. abre uma WS dedicada (endpoint atual + /bridge-tunnel?id=<id>)
//  3. faz pipe bidirecional TCP <-> WS (frames binários)
//
// Isto NÃO interfere com a shell: o marcador é intercetado em runSession
// (case 0x1/0x2) antes de chegar ao stdin.

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
)

// handleTunnelOrder recebe o payload já sem o marcador (ex: "<id> 127.0.0.1:3389").
// endpoint é o endpoint WS atual (para abrir a WS dedicada no mesmo servidor).
func handleTunnelOrder(endpoint, payload string) {
	parts := strings.Fields(payload)
	if len(parts) < 2 {
		logf("túnel: ordem inválida: %q", payload)
		return
	}
	id := parts[0]
	remote := parts[1]
	// o servidor pode enviar só a porta (ex: "5901"): assumir loopback
	if !strings.Contains(remote, ":") {
		remote = "127.0.0.1:" + remote
	}

	// 1. liga TCP ao destino remoto
	rc, err := net.DialTimeout("tcp", remote, 15*time.Second)
	if err != nil {
		logf("túnel %s: dial %s falhou: %v", id, remote, err)
		return
	}
	logf("túnel %s: aberto para %s", id, remote)

	// 2. WS dedicada
	tc, br, err := dialTunnelWS(endpoint, cfgKey, id)
	if err != nil {
		logf("túnel %s: ws falhou: %v", id, err)
		rc.Close()
		return
	}
	defer tc.Close()
	defer rc.Close()
	logf("túnel %s: ws dedicada ligada", id)

	done := make(chan struct{})
	defer close(done)

	// TCP -> WS (frames binários)
	go func() {
		buf := make([]byte, 32768)
		for {
			select {
			case <-done:
				return
			default:
			}
			n, err := rc.Read(buf)
			if n > 0 {
				mask := randMask()
				if werr := tc.writeFrame(0x2, buf[:n], mask); werr != nil {
					rc.Close()
					return
				}
			}
			if err != nil {
				// fim do TCP: avisa o servidor para ele fechar a ligação do
				// operador (senão o cliente FTP/ssh fica pendurado até timeout)
				rc.Close()
				tc.writeFrame(0x8, nil, randMask())
				tc.Close()
				return
			}
		}
	}()

	// WS -> TCP
	for {
		opcode, payload, err := readFrame(br)
		if err != nil {
			break
		}
		switch opcode {
		case 0x8:
			return
		case 0x9:
			tc.writeFrame(0xA, payload, randMask())
		case 0x2, 0x1:
			if _, err := rc.Write(payload); err != nil {
				return
			}
		}
	}
}

// dialTunnelWS abre uma WS dedicada no mesmo servidor (endpoint base) com path
// /bridge-tunnel?id=<id>. Usa o mesmo esquema de connectWS mas com path custom.
func dialTunnelWS(endpoint, key, id string) (*wsConn, *bufio.Reader, error) {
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
		if err != nil {
			return nil, nil, err
		}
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
	q := url.Values{}
	q.Set("key", key)
	// viaja na rota do shell: proxies por caminho (player /rede/bridge) só
	// deixam passar upgrades nesse path — o servidor distingue por ?tunnel=
	q.Set("tunnel", id)
	req := fmt.Sprintf("GET %s?%s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
		u.Path, q.Encode(), u.Host, wsKey)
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
		return nil, nil, fmt.Errorf("handshake túnel falhou: %s", strings.TrimSpace(statusLine))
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
		return nil, nil, fmt.Errorf("accept inválido no túnel")
	}
	return &wsConn{Conn: conn}, br, nil
}
