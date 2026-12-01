package main

// Servidor SSH embutido no bridge-client.
// Dá shell (cmd.exe/powershell no Windows, sh no resto), execução de comando
// único (ssh host comando) e SFTP com raiz fixa — sem precisar de OpenSSH
// Server instalado nem de administrador no dispositivo.
//
// Porta local: SSH_PORT (default 127.0.0.1:2222). Só é alcançável através do
// túnel autenticado do bridge.

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

type sshService struct {
	listen   string
	user     string
	pass     string
	root     string
	authKeys string // ficheiro com chaves públicas autorizadas (opcional)
	hostKey  string // ficheiro da host key (opcional; default ao lado do config)
	listener net.Listener
	mu       sync.Mutex
}

var sshSvc *sshService

func startSSHService(c *sshService) {
	if c.user == "" {
		c.user = "bridge"
	}
	cfg := &ssh.ServerConfig{
		ServerVersion: "SSH-2.0-JarbasBridge_1.0",
	}
	cfg.PasswordCallback = func(conn ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
		if subtle.ConstantTimeCompare([]byte(conn.User()), []byte(c.user)) == 1 &&
			subtle.ConstantTimeCompare(pw, []byte(c.pass)) == 1 {
			return nil, nil
		}
		return nil, fmt.Errorf("autenticação falhada para %s", conn.User())
	}
	if c.authKeys != "" {
		if data, err := os.ReadFile(c.authKeys); err == nil {
			for len(data) > 0 {
				pub, _, _, rest, err := ssh.ParseAuthorizedKey(data)
				if err != nil {
					break
				}
				data = rest
				pk := pub
				cfg.PublicKeyCallback = func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
					if subtle.ConstantTimeCompare(key.Marshal(), pk.Marshal()) == 1 {
						return nil, nil
					}
					return nil, fmt.Errorf("chave não autorizada")
				}
			}
		} else {
			logf("ssh: SSH_AUTHORIZED_KEYS ilegível (%v) — só password", err)
		}
	}

	signer, err := loadOrCreateHostKey(c.hostKey)
	if err != nil {
		logf("ssh: host key: %v", err)
		return
	}
	cfg.AddHostKey(signer)

	ln, err := net.Listen("tcp", c.listen)
	if err != nil {
		logf("ssh: listen %s: %v", c.listen, err)
		return
	}
	c.listener = ln
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serveSSHConn(conn, cfg, c)
		}
	}()
	logf("ssh: a escutar em %s (user=%s root=%s)", c.listen, c.user, c.root)
}

// loadOrCreateHostKey mantém a identidade do servidor estável entre arranques.
func loadOrCreateHostKey(path string) (ssh.Signer, error) {
	if path == "" {
		path = filepath.Join(exeDir(), "ssh_host_ed25519_key")
	}
	if data, err := os.ReadFile(path); err == nil {
		s, err := ssh.ParsePrivateKey(data)
		if err == nil {
			return s, nil
		}
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	block, err := ssh.MarshalPrivateKey(priv, "jarbas bridge host key")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0600); err != nil {
		logf("ssh: não consegui guardar host key (%v) — chave efémera", err)
	}
	return ssh.NewSignerFromKey(priv)
}

func serveSSHConn(nc net.Conn, cfg *ssh.ServerConfig, c *sshService) {
	defer nc.Close()
	sc, chans, reqs, err := ssh.NewServerConn(nc, cfg)
	if err != nil {
		return
	}
	defer sc.Close()
	client := sc.User()
	logf("ssh: sessão de %s (%s)", client, nc.RemoteAddr())
	go ssh.DiscardRequests(reqs)
	for newCh := range chans {
		if newCh.ChannelType() != "session" {
			newCh.Reject(ssh.UnknownChannelType, "só canais de sessão")
			continue
		}
		ch, chReqs, err := newCh.Accept()
		if err != nil {
			continue
		}
		go serveSSHSession(ch, chReqs, c)
	}
}

func serveSSHSession(ch ssh.Channel, reqs <-chan *ssh.Request, c *sshService) {
	defer ch.Close()
	var env []string
	for req := range reqs {
		switch req.Type {
		case "env":
			// string nome, string valor
			var kv struct{ Key, Value string }
			if err := ssh.Unmarshal(req.Payload, &kv); err == nil && kv.Key != "" {
				env = append(env, kv.Key+"="+kv.Value)
			}
			req.Reply(true, nil)
		case "pty-req":
			// sem PTY real: aceita para o cliente não bloquear
			req.Reply(true, nil)
		case "window-change":
			req.Reply(true, nil)
		case "shell":
			req.Reply(true, nil)
			code := runSSHProcess(ch, nil, env, c.root)
			sendExitStatus(ch, code)
			return
		case "exec":
			var payload struct{ Command string }
			if err := ssh.Unmarshal(req.Payload, &payload); err != nil {
				req.Reply(false, nil)
				return
			}
			req.Reply(true, nil)
			cmd := shellCommand(payload.Command)
			code := runSSHProcess(ch, cmd, env, c.root)
			sendExitStatus(ch, code)
			return
		case "subsystem":
			var payload struct{ Subsystem string }
			if err := ssh.Unmarshal(req.Payload, &payload); err != nil || payload.Subsystem != "sftp" {
				req.Reply(false, nil)
				return
			}
			req.Reply(true, nil)
			h := jailHandlers{v: newVFS(c.root)}
			srv := sftp.NewRequestServer(ch, sftp.Handlers{
				FileGet:  h,
				FilePut:  h,
				FileCmd:  h,
				FileList: h,
			}, sftp.WithStartDirectory("/"))
			if err := srv.Serve(); err != nil && err.Error() != "EOF" {
				logf("sftp: %v", err)
			}
			srv.Close()
			return
		default:
			req.Reply(false, nil)
		}
	}
}

// shellCommand devolve o *exec.Cmd a executar (comando único) conforme o SO.
func shellCommand(command string) *exec.Cmd {
	if command == "" {
		return nil
	}
	if runtime.GOOS == "windows" {
		cmd := exec.Command("cmd.exe", "/c", command)
		cmd.SysProcAttr = hiddenProcAttr()
		return cmd
	}
	return exec.Command("/bin/sh", "-c", command)
}

// interactiveShell devolve o processo de shell interativa do SO.
func interactiveShell() *exec.Cmd {
	if runtime.GOOS == "windows" {
		cmd := exec.Command("cmd.exe")
		cmd.SysProcAttr = hiddenProcAttr()
		return cmd
	}
	return exec.Command("/bin/sh")
}

// runSSHProcess liga um processo ao canal SSH e devolve o exit code.
func runSSHProcess(ch ssh.Channel, cmd *exec.Cmd, env []string, root string) int {
	if cmd == nil {
		cmd = interactiveShell()
	}
	if len(env) > 0 {
		cmd.Env = append(os.Environ(), env...)
	}
	if root != "" {
		cmd.Dir = root
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		fmt.Fprintf(ch, "erro: %v\r\n", err)
		return 1
	}
	cmd.Stdout = ch
	cmd.Stderr = ch.Stderr()
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(ch, "erro ao arrancar shell: %v\r\n", err)
		return 1
	}
	go func() {
		done := make(chan struct{})
		go func() {
			buf := make([]byte, 4096)
			for {
				n, err := ch.Read(buf)
				if n > 0 {
					if _, werr := stdin.Write(buf[:n]); werr != nil {
						break
					}
				}
				if err != nil {
					break
				}
			}
			stdin.Close()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(24 * time.Hour):
		}
	}()
	err = cmd.Wait()
	if err == nil {
		return 0
	}
	if ee, ok := err.(*exec.ExitError); ok {
		return ee.ExitCode()
	}
	return 1
}

func sendExitStatus(ch ssh.Channel, code int) {
	status := struct{ Status uint32 }{uint32(code)}
	ch.SendRequest("exit-status", false, ssh.Marshal(&status))
}

// sshServiceFromConfig monta o serviço a partir do config.txt.
func sshServiceFromConfig() *sshService {
	svc := &sshService{
		listen:   cfgSSHListen,
		user:     cfgSSHUser,
		pass:     cfgSSHPass,
		root:     cfgFileRoot,
		authKeys: cfgSSHAuthKeys,
		hostKey:  cfgSSHHostKey,
	}
	if svc.pass == "" {
		svc.pass = cfgKey // default: password = chave do bridge
	}
	if svc.authKeys != "" && !filepath.IsAbs(svc.authKeys) {
		svc.authKeys = filepath.Join(exeDir(), svc.authKeys)
	}
	return svc
}

var _ = strings.TrimSpace
