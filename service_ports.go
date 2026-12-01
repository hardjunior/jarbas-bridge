package main

// Serviços de acesso por dispositivo: SSH, FTP(+dados), WinRM e RDP.
//
// O cliente embute os servidores (SSH/SFTP, FTP, WinRM) em loopback; o
// bridge-server expõe cada um numa porta local determinística, derivada do
// nome do dispositivo, para o operador ligar com o cliente nativo:
//
//	GET /api/service?key=..&device=pc-x&service=ssh
//	GET /api/services?key=..&device=pc-x
//	GET /api/service/stop?key=..&device=pc-x&service=ssh
//
// O FTP usa dois túneis (controlo + dados); o proxy local reescreve o PASV
// para a porta de dados local, por isso `ftp`/`curl`/FileZilla funcionam sem
// configuração especial.

import (
	"bufio"
	"fmt"
	"hash/crc32"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

type svcEntry struct {
	Device     string `json:"device"`
	Service    string `json:"service"`
	Listen     string `json:"listen"`
	DataListen string `json:"data_listen,omitempty"`
	Remote     string `json:"remote"`
	Command    string `json:"comando"`
	controlLn  net.Listener
	dataLn     net.Listener
}

var (
	svcMu     sync.Mutex
	svcActive = map[string]*svcEntry{} // device|service
	// cada serviço tem uma faixa própria de 2000 portas; o FTP usa DUAS
	// (controlo e dados) para não colidir com o WinRM/RDP.
	svcBase = map[string]int{
		"ssh":     22000,
		"ftp":     24000,
		"ftpdata": 25000,
		"winrm":   26000,
		"rdp":     27000,
	}
)

// svcLocalPort deriva uma porta estável a partir do nome do dispositivo.
func svcLocalPort(device, service string) int {
	base, ok := svcBase[service]
	if !ok {
		base = 30000
	}
	return base + int(crc32.ChecksumIEEE([]byte(strings.ToLower(device)))%2000)
}

func svcListenHost() string {
	if cfgSvcHost != "" {
		return cfgSvcHost
	}
	return "127.0.0.1"
}

func apiService(w http.ResponseWriter, r *http.Request) {
	if !apiAuth(r) {
		writeJSON(w, 403, map[string]string{"erro": "chave inválida"})
		return
	}
	q := r.URL.Query()
	device := strings.TrimSpace(q.Get("device"))
	service := strings.ToLower(strings.TrimSpace(q.Get("service")))
	if device == "" || service == "" {
		writeJSON(w, 400, map[string]string{"erro": "falta device ou service"})
		return
	}
	if reg.find(device) == nil {
		writeJSON(w, 404, map[string]string{"erro": "dispositivo não ligado: " + device})
		return
	}
	key := device + "|" + service
	svcMu.Lock()
	if e := svcActive[key]; e != nil {
		svcMu.Unlock()
		writeJSON(w, 200, e)
		return
	}
	svcMu.Unlock()

	e, err := openService(device, service, q.Get("remote"))
	if err != nil {
		writeJSON(w, 500, map[string]string{"erro": err.Error()})
		return
	}
	svcMu.Lock()
	svcActive[key] = e
	svcMu.Unlock()
	logfSrv("serviço %s de '%s' em %s", service, device, e.Listen)
	writeJSON(w, 200, e)
}

// listenWithFallback tenta a porta base e, se estiver ocupada, as seguintes na
// mesma faixa (+1..+9). Devolve o listener e a porta real fica em Addr().
func listenWithFallback(host string, base int) (net.Listener, error) {
	var lastErr error
	for i := 0; i < 10; i++ {
		addr := net.JoinHostPort(host, strconv.Itoa(base+i))
		ln, err := net.Listen("tcp", addr)
		if err == nil {
			return ln, nil
		}
		lastErr = err
		if !strings.Contains(err.Error(), "address already in use") {
			return nil, fmt.Errorf("listen %s: %v", addr, err)
		}
	}
	return nil, fmt.Errorf("portas %d-%d ocupadas em %s: %v", base, base+9, host, lastErr)
}

func openService(device, service, remoteOverride string) (*svcEntry, error) {
	host := svcListenHost()
	remote := remoteOverride
	sess := reg.find(device)
	switch service {
	case "ssh", "winrm", "rdp":
		def := map[string]string{"ssh": "2222", "winrm": "5985", "rdp": "3389"}[service]
		if remote == "" && sess != nil {
			if p, ok := sess.services[service]; ok && p[0] != "" {
				remote = p[0] // porta que o cliente anunciou no handshake
			}
		}
		if remote == "" {
			remote = def
		}
		ln, err := listenWithFallback(host, svcLocalPort(device, service))
		if err != nil {
			return nil, err
		}
		go acceptServiceTunnel(ln, device, "127.0.0.1:"+portOnly(remote))
		e := &svcEntry{Device: device, Service: service, Listen: ln.Addr().String(), Remote: remote, controlLn: ln}
		e.Command = serviceCommand(service, ln.Addr().String())
		return e, nil
	case "ftp":
		ctrlRemote, dataRemote := "2121", "2122"
		if remote == "" && sess != nil {
			if p, ok := sess.services["ftp"]; ok {
				if p[0] != "" {
					ctrlRemote = p[0]
				}
				if p[1] != "" {
					dataRemote = p[1]
				}
			}
		}
		if remote != "" {
			if parts := strings.SplitN(remote, ",", 2); len(parts) == 2 {
				ctrlRemote, dataRemote = parts[0], parts[1]
			} else {
				ctrlRemote = remote
			}
		}
		ctrlPort := svcLocalPort(device, "ftp")
		dataPort := svcLocalPort(device, "ftpdata")
		e, err := startFTPProxy(device,
			net.JoinHostPort(host, strconv.Itoa(ctrlPort)),
			net.JoinHostPort(host, strconv.Itoa(dataPort)),
			"127.0.0.1:"+portOnly(ctrlRemote),
			"127.0.0.1:"+portOnly(dataRemote))
		if err != nil {
			return nil, err
		}
		e.Remote = ctrlRemote + " (dados " + dataRemote + ")"
		return e, nil
	}
	return nil, fmt.Errorf("serviço desconhecido: %s", service)
}

func portOnly(a string) string {
	if i := strings.LastIndex(a, ":"); i >= 0 {
		return a[i+1:]
	}
	return a
}

func serviceCommand(service, listen string) string {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		host, port = "127.0.0.1", portOnly(listen)
	}
	switch service {
	case "ssh":
		return "ssh -p " + port + " bridge@" + host
	case "winrm":
		return "http://" + host + ":" + port + "/wsman (Basic, user bridge)"
	case "rdp":
		return "mstsc /v:" + host + ":" + port
	case "ftp":
		return "ftp -p " + host + " " + port
	}
	return listen
}

// acceptServiceTunnel aceita ligações locais e liga cada uma ao serviço remoto.
func acceptServiceTunnel(ln net.Listener, device, remote string) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func(local net.Conn) {
			defer local.Close()
			remoteConn, err := tunnelConn(device, remote)
			if err != nil {
				logfSrv("serviço: túnel para %s falhou: %v", remote, err)
				return
			}
			defer remoteConn.Close()
			pipeBoth(local, remoteConn)
		}(conn)
	}
}

func pipeBoth(a, b net.Conn) {
	done := make(chan struct{}, 2)
	go func() { io.Copy(a, b); done <- struct{}{} }()
	go func() { io.Copy(b, a); done <- struct{}{} }()
	<-done
}

// ---------------- proxy FTP (reescreve PASV/EPSV para a porta local) ----------------

func startFTPProxy(device, ctrlAddr, dataAddr, remoteCtrl, remoteData string) (*svcEntry, error) {
	_, ctrlPortStr, _ := net.SplitHostPort(ctrlAddr)
	ctrlPort, _ := strconv.Atoi(ctrlPortStr)
	ctrlLn, err := listenWithFallback(svcListenHost(), ctrlPort)
	if err != nil {
		return nil, err
	}
	_, dataPortStr, _ := net.SplitHostPort(dataAddr)
	dataPort, _ := strconv.Atoi(dataPortStr)
	dataLn, err := listenWithFallback(svcListenHost(), dataPort)
	if err != nil {
		ctrlLn.Close()
		return nil, err
	}
	go acceptServiceTunnel(dataLn, device, remoteData)

	go func() {
		for {
			conn, err := ctrlLn.Accept()
			if err != nil {
				return
			}
			go proxyFTPControl(conn, device, remoteCtrl, dataLn.Addr().String())
		}
	}()
	e := &svcEntry{
		Device: device, Service: "ftp",
		Listen: ctrlLn.Addr().String(), DataListen: dataLn.Addr().String(),
		controlLn: ctrlLn, dataLn: dataLn,
	}
	e.Command = serviceCommand("ftp", ctrlLn.Addr().String())
	return e, nil
}

// proxyFTPControl copia o canal de controlo reescrevendo as respostas passivas
// para apontarem para o listener de dados local.
func proxyFTPControl(local net.Conn, device, remoteCtrl, dataAddr string) {
	defer local.Close()
	rc, err := tunnelConn(device, remoteCtrl)
	if err != nil {
		fmt.Fprintf(local, "421 bridge: dispositivo indisponível\r\n")
		return
	}
	defer rc.Close()
	_, dataPort, _ := net.SplitHostPort(dataAddr)
	dport, _ := strconv.Atoi(dataPort)

	// servidor -> cliente (com reescrita)
	go func() {
		br := bufio.NewReader(rc)
		for {
			line, err := br.ReadString('\n')
			if line != "" {
				line = rewritePassive(line, dport)
				if _, werr := io.WriteString(local, line); werr != nil {
					break
				}
			}
			if err != nil {
				local.Close()
				break
			}
		}
	}()
	// cliente -> servidor
	io.Copy(rc, local)
}

// rewritePassive troca o host/porta do PASV (227) e a porta do EPSV (229).
func rewritePassive(line string, dataPort int) string {
	up := strings.ToUpper(line)
	if strings.HasPrefix(up, "227") {
		if i := strings.Index(line, "("); i >= 0 {
			if j := strings.Index(line[i:], ")"); j >= 0 {
				return line[:i] + fmt.Sprintf("(127,0,0,1,%d,%d)", dataPort/256, dataPort%256) + line[i+j+1:]
			}
		}
		return line
	}
	if strings.HasPrefix(up, "229") {
		if i := strings.Index(line, "(|||"); i >= 0 {
			if j := strings.Index(line[i:], "|)"); j >= 0 {
				return line[:i] + fmt.Sprintf("(|||%d|)", dataPort) + line[i+j+2:]
			}
		}
	}
	return line
}

func apiServices(w http.ResponseWriter, r *http.Request) {
	if !apiAuth(r) {
		writeJSON(w, 403, map[string]string{"erro": "chave inválida"})
		return
	}
	device := strings.TrimSpace(r.URL.Query().Get("device"))
	svcMu.Lock()
	defer svcMu.Unlock()
	out := []*svcEntry{}
	for _, e := range svcActive {
		if device == "" || e.Device == device {
			out = append(out, e)
		}
	}
	writeJSON(w, 200, map[string]interface{}{"servicos": out})
}

func apiServiceStop(w http.ResponseWriter, r *http.Request) {
	if !apiAuth(r) {
		writeJSON(w, 403, map[string]string{"erro": "chave inválida"})
		return
	}
	q := r.URL.Query()
	key := strings.TrimSpace(q.Get("device")) + "|" + strings.ToLower(strings.TrimSpace(q.Get("service")))
	svcMu.Lock()
	e := svcActive[key]
	delete(svcActive, key)
	svcMu.Unlock()
	if e == nil {
		writeJSON(w, 404, map[string]string{"erro": "serviço não está aberto"})
		return
	}
	if e.controlLn != nil {
		e.controlLn.Close()
	}
	if e.dataLn != nil {
		e.dataLn.Close()
	}
	writeJSON(w, 200, map[string]string{"status": "fechado", "listen": e.Listen})
}

// keepAlive evita avisos de import não usado em builds futuros.
var _ = time.Second
