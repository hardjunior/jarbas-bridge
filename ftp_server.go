package main

// Servidor FTP embutido no bridge-client (porta FTP_PORT, default 2121).
// Modo passivo numa porta fixa (FTP_DATA_PORT, default 2122) para poder ser
// tunelada por uma porta só. O bridge-server reescreve o PASV para a porta
// local do operador (ftp_proxy.go), por isso o cliente FTP vê tudo em
// 127.0.0.1.
//
// Suporta: USER/PASS, PWD/CWD/CDUP, TYPE, PASV/EPSV, LIST/NLST/MLSD, RETR,
// STOR/APPE, REST, DELE, MKD/RMD, RNFR/RNTO, SIZE, MDTM, FEAT, SYST, NOOP, QUIT
// com raiz fixa (FTP_ROOT).

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"strconv"
	"strings"
	"time"
)

type ftpService struct {
	listen   string
	dataAddr string
	user     string
	pass     string
	root     string
	pasvHost string
	v        *vfs
	dataLn   net.Listener
	dataCh   chan net.Conn
}

func startFTPService(c *ftpService) {
	c.v = newVFS(c.root)
	ln, err := net.Listen("tcp", c.listen)
	if err != nil {
		logf("ftp: listen %s: %v", c.listen, err)
		return
	}
	// listener de dados persistente: o túnel do operador pode ligar antes do PASV
	dln, err := net.Listen("tcp", c.dataAddr)
	if err != nil {
		logf("ftp: listen dados %s: %v", c.dataAddr, err)
		ln.Close()
		return
	}
	c.dataLn = dln
	c.dataCh = make(chan net.Conn, 4)
	go func() {
		for {
			conn, err := dln.Accept()
			if err != nil {
				return
			}
			select {
			case c.dataCh <- conn:
			default:
				conn.Close() // fila cheia: descarta
			}
		}
	}()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serveFTPConn(conn, c)
		}
	}()
	logf("ftp: a escutar em %s (dados %s, root %s)", c.listen, c.dataAddr, c.root)
}

func ftpServiceFromConfig() *ftpService {
	svc := &ftpService{
		listen:   cfgFTPListen,
		dataAddr: cfgFTPDataListen,
		user:     cfgFTPUser,
		pass:     cfgFTPPass,
		root:     cfgFileRoot,
		pasvHost: cfgFTPPasvHost,
	}
	if svc.user == "" {
		svc.user = "bridge"
	}
	if svc.pass == "" {
		svc.pass = cfgKey
	}
	return svc
}

// ---------------- sessão de controlo ----------------

type ftpSession struct {
	conn net.Conn
	bw   *bufio.Writer
	c    *ftpService
	cwd  string
	user string
	auth bool
	typ  string
	rest int64
	rnfr string
}

func (s *ftpSession) reply(code int, msg string) {
	fmt.Fprintf(s.bw, "%d %s\r\n", code, msg)
	s.bw.Flush()
}

func (s *ftpSession) replyMulti(code int, lines []string) {
	fmt.Fprintf(s.bw, "%d-%s\r\n", code, lines[0])
	for _, l := range lines[1:] {
		fmt.Fprintf(s.bw, " %s\r\n", l)
	}
	fmt.Fprintf(s.bw, "%d End\r\n", code)
	s.bw.Flush()
}

func (s *ftpSession) abs(p string) string {
	if strings.HasPrefix(p, "/") {
		return path.Clean(p)
	}
	return path.Clean(path.Join(s.cwd, p))
}

func serveFTPConn(nc net.Conn, c *ftpService) {
	defer nc.Close()
	s := &ftpSession{conn: nc, bw: bufio.NewWriter(nc), c: c, cwd: "/", typ: "I"}
	s.reply(220, "Jarbas Bridge FTP pronto")
	br := bufio.NewReader(nc)
	for {
		nc.SetReadDeadline(time.Now().Add(10 * time.Minute))
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			continue
		}
		cmd, arg := line, ""
		if i := strings.IndexByte(line, ' '); i > 0 {
			cmd, arg = line[:i], strings.TrimSpace(line[i+1:])
		}
		cmd = strings.ToUpper(cmd)
		if !s.handle(cmd, arg) {
			return
		}
	}
}

func (s *ftpSession) handle(cmd, arg string) bool {
	if !s.auth && cmd != "USER" && cmd != "PASS" && cmd != "QUIT" && cmd != "FEAT" && cmd != "SYST" && cmd != "AUTH" && cmd != "OPTS" {
		s.reply(530, "Faça login primeiro")
		return true
	}
	switch cmd {
	case "USER":
		s.user = arg
		s.reply(331, "Password necessária")
	case "PASS":
		if s.user == s.c.user && arg == s.c.pass {
			s.auth = true
			s.reply(230, "Login efetuado")
		} else {
			s.reply(530, "Credenciais inválidas")
		}
	case "SYST":
		s.reply(215, "UNIX Type: L8")
	case "FEAT":
		s.replyMulti(211, []string{"Features:", "EPSV", "PASV", "SIZE", "MDTM", "REST STREAM", "MLSD", "MLST type*;size*;modify*;", "UTF8"})
	case "OPTS":
		s.reply(200, "OK")
	case "AUTH":
		s.reply(502, "TLS não suportado (o canal já vai cifrado no túnel)")
	case "PWD", "XPWD":
		s.reply(257, `"`+s.cwd+`"`)
	case "CWD", "XCWD":
		target := s.abs(arg)
		real, err := s.c.v.resolve(target)
		if err != nil {
			s.reply(550, "Caminho inválido")
			return true
		}
		st, err := os.Stat(real)
		if err != nil || !st.IsDir() {
			s.reply(550, "Diretório inexistente")
			return true
		}
		s.cwd = target
		s.reply(250, "Diretório alterado")
	case "CDUP", "XCUP":
		s.cwd = path.Dir(s.cwd)
		s.reply(250, "Diretório alterado")
	case "TYPE":
		s.typ = strings.ToUpper(arg)
		s.reply(200, "Tipo "+s.typ)
	case "MODE", "STRU":
		s.reply(200, "OK")
	case "PASV":
		host := s.c.pasvHost
		if host == "" {
			host = "127.0.0.1"
		}
		_, portStr, _ := net.SplitHostPort(s.c.dataLn.Addr().String())
		port, _ := strconv.Atoi(portStr)
		ip := strings.Split(host, ".")
		if len(ip) != 4 {
			ip = []string{"127", "0", "0", "1"}
		}
		s.reply(227, fmt.Sprintf("Entering Passive Mode (%s,%s,%s,%s,%d,%d)", ip[0], ip[1], ip[2], ip[3], port/256, port%256))
	case "EPSV":
		_, portStr, _ := net.SplitHostPort(s.c.dataLn.Addr().String())
		s.reply(229, fmt.Sprintf("Entering Extended Passive Mode (|||%s|)", portStr))
	case "PORT", "EPRT":
		s.reply(502, "Modo ativo não suportado — use PASV/EPSV")
	case "LIST", "NLST", "MLSD":
		s.doList(cmd, arg)
	case "RETR":
		s.doRetr(arg)
	case "STOR", "APPE":
		s.doStor(arg, cmd == "APPE")
	case "REST":
		n, err := strconv.ParseInt(strings.TrimSpace(arg), 10, 64)
		if err != nil || n < 0 {
			s.reply(501, "Offset inválido")
			return true
		}
		s.rest = n
		s.reply(350, "Offset aceite")
	case "SIZE":
		real, err := s.c.v.resolve(s.abs(arg))
		if err != nil {
			s.reply(550, "Caminho inválido")
			return true
		}
		st, err := os.Stat(real)
		if err != nil || st.IsDir() {
			s.reply(550, "Ficheiro inexistente")
			return true
		}
		s.reply(213, strconv.FormatInt(st.Size(), 10))
	case "MDTM":
		real, err := s.c.v.resolve(s.abs(arg))
		if err != nil {
			s.reply(550, "Caminho inválido")
			return true
		}
		st, err := os.Stat(real)
		if err != nil {
			s.reply(550, "Ficheiro inexistente")
			return true
		}
		s.reply(213, st.ModTime().UTC().Format("20060102150405"))
	case "DELE":
		real, err := s.c.v.resolve(s.abs(arg))
		if err != nil {
			s.reply(550, "Caminho inválido")
			return true
		}
		if err := os.Remove(real); err != nil {
			s.reply(550, "Falha ao apagar")
			return true
		}
		s.reply(250, "Apagado")
	case "MKD", "XMKD":
		real, err := s.c.v.resolve(s.abs(arg))
		if err != nil {
			s.reply(550, "Caminho inválido")
			return true
		}
		if err := os.Mkdir(real, 0755); err != nil {
			s.reply(550, "Falha ao criar diretório")
			return true
		}
		s.reply(257, `"`+s.abs(arg)+`" criado`)
	case "RMD", "XRMD":
		real, err := s.c.v.resolve(s.abs(arg))
		if err != nil {
			s.reply(550, "Caminho inválido")
			return true
		}
		if err := os.Remove(real); err != nil {
			s.reply(550, "Falha ao remover diretório")
			return true
		}
		s.reply(250, "Diretório removido")
	case "RNFR":
		real, err := s.c.v.resolve(s.abs(arg))
		if err != nil {
			s.reply(550, "Caminho inválido")
			return true
		}
		if _, err := os.Stat(real); err != nil {
			s.reply(550, "Ficheiro inexistente")
			return true
		}
		s.rnfr = s.abs(arg)
		s.reply(350, "Pronto para renomear")
	case "RNTO":
		if s.rnfr == "" {
			s.reply(503, "RNFR em falta")
			return true
		}
		from, err1 := s.c.v.resolve(s.rnfr)
		to, err2 := s.c.v.resolve(s.abs(arg))
		if err1 != nil || err2 != nil {
			s.reply(550, "Caminho inválido")
			return true
		}
		if err := os.Rename(from, to); err != nil {
			s.reply(550, "Falha ao renomear")
			return true
		}
		s.rnfr = ""
		s.reply(250, "Renomeado")
	case "NOOP":
		s.reply(200, "OK")
	case "QUIT":
		s.reply(221, "Até logo")
		return false
	default:
		s.reply(502, "Comando não implementado: "+cmd)
	}
	return true
}

// dataConn espera pela ligação de dados do operador (já tunelada).
func (s *ftpSession) dataConn() (net.Conn, bool) {
	select {
	case conn := <-s.c.dataCh:
		return conn, true
	case <-time.After(30 * time.Second):
		s.reply(425, "Sem ligação de dados (PASV)")
		return nil, false
	}
}

func (s *ftpSession) doList(cmd, arg string) {
	s.reply(150, "A abrir listagem")
	dc, ok := s.dataConn()
	if !ok {
		return
	}
	defer dc.Close()
	target := s.abs(arg)
	// LIST com flags (-la) — ignora flags
	if strings.HasPrefix(arg, "-") {
		target = s.cwd
	}
	real, err := s.c.v.resolve(target)
	if err != nil {
		return
	}
	st, err := os.Stat(real)
	if err != nil {
		return
	}
	entries := []os.FileInfo{}
	if st.IsDir() {
		des, _ := os.ReadDir(real)
		for _, de := range des {
			if fi, err := de.Info(); err == nil {
				entries = append(entries, fi)
			}
		}
	} else {
		entries = append(entries, st)
	}
	bw := bufio.NewWriter(dc)
	for _, fi := range entries {
		switch cmd {
		case "NLST":
			fmt.Fprintf(bw, "%s\r\n", fi.Name())
		case "MLSD":
			kind := "file"
			if fi.IsDir() {
				kind = "dir"
			}
			fmt.Fprintf(bw, "type=%s;size=%d;modify=%s; %s\r\n", kind, fi.Size(), fi.ModTime().UTC().Format("20060102150405"), fi.Name())
		default:
			fmt.Fprintf(bw, "%s\r\n", lsLine(fi))
		}
	}
	bw.Flush()
	s.reply(226, "Listagem concluída")
}

// lsLine formata no estilo `ls -l` (o que clientes FTP esperam no LIST).
func lsLine(fi os.FileInfo) string {
	mode := "-"
	if fi.IsDir() {
		mode = "d"
	}
	mtime := fi.ModTime()
	var t string
	if time.Since(mtime) > 180*24*time.Hour {
		t = mtime.Format("Jan _2  2006")
	} else {
		t = mtime.Format("Jan _2 15:04")
	}
	return fmt.Sprintf("%srw-r--r--   1 owner group %12d %s %s", mode, fi.Size(), t, fi.Name())
}

func (s *ftpSession) doRetr(arg string) {
	real, err := s.c.v.resolve(s.abs(arg))
	if err != nil {
		s.reply(550, "Caminho inválido")
		return
	}
	f, err := os.Open(real)
	if err != nil {
		s.reply(550, "Ficheiro inexistente")
		return
	}
	defer f.Close()
	st, _ := f.Stat()
	if s.rest > 0 {
		if _, err := f.Seek(s.rest, io.SeekStart); err != nil {
			s.reply(551, "Offset inválido")
			return
		}
	}
	s.reply(150, fmt.Sprintf("A enviar %d bytes", st.Size()-s.rest))
	dc, ok := s.dataConn()
	if !ok {
		return
	}
	defer dc.Close()
	io.Copy(dc, f)
	s.rest = 0
	s.reply(226, "Transferência concluída")
}

func (s *ftpSession) doStor(arg string, appendMode bool) {
	real, err := s.c.v.resolve(s.abs(arg))
	if err != nil {
		s.reply(550, "Caminho inválido")
		return
	}
	flags := os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	if appendMode || s.rest > 0 {
		flags = os.O_WRONLY | os.O_CREATE
	}
	f, err := os.OpenFile(real, flags, 0644)
	if err != nil {
		s.reply(550, "Não foi possível criar")
		return
	}
	defer f.Close()
	if s.rest > 0 {
		f.Seek(s.rest, io.SeekStart)
		s.rest = 0
	} else if appendMode {
		f.Seek(0, io.SeekEnd)
	}
	s.reply(150, "A receber dados")
	dc, ok := s.dataConn()
	if !ok {
		return
	}
	defer dc.Close()
	n, err := io.Copy(f, dc)
	if err != nil {
		s.reply(426, "Transferência interrompida")
		return
	}
	s.reply(226, fmt.Sprintf("Recebidos %d bytes", n))
}
