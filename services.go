package main

// Configuração e arranque dos serviços embutidos do cliente: SSH/SFTP, FTP e
// WinRM. Todos escutam em loopback e só são alcançáveis pelo túnel do bridge.
//
// Chaves no config.txt (todas opcionais):
//   SSH_PORT=127.0.0.1:2222      SSH_USER=bridge       SSH_PASS=<default KEY>
//   SSH_AUTHORIZED_KEYS=autorizadas.pub
//   FTP_PORT=127.0.0.1:2121      FTP_DATA_PORT=127.0.0.1:2122
//   FTP_USER=bridge              FTP_PASS=<default KEY>
//   WINRM_PORT=127.0.0.1:5985    WINRM_USER=bridge     WINRM_PASS=<default KEY>
//   FILES_ROOT=/                 raiz do SFTP e do FTP
//   SERVICES=true                liga/desliga os três

import (
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"
)

var (
	cfgSSHListen     = "127.0.0.1:2222"
	cfgSSHUser       = "bridge"
	cfgSSHPass       = ""
	cfgSSHAuthKeys   = ""
	cfgSSHHostKey    = ""
	cfgFTPListen     = "127.0.0.1:2121"
	cfgFTPDataListen = "127.0.0.1:2122"
	cfgFTPUser       = "bridge"
	cfgFTPPass       = ""
	cfgFTPPasvHost   = ""
	cfgWinRMListen   = "127.0.0.1:5985"
	cfgWinRMUser     = "bridge"
	cfgWinRMPass     = ""
	cfgFileRoot      = ""
	cfgServicesOn    = true

	svcOnce    sync.Once
	svcRunning = map[string]string{}
)

// loadServiceConfig lê as chaves de serviço do config.txt (por cima dos defaults).
func loadServiceConfig() {
	data, err := os.ReadFile(configPath())
	if err != nil {
		applyFileRootDefault()
		return
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		i := strings.IndexByte(line, '=')
		if i < 0 {
			continue
		}
		key := strings.ToUpper(strings.TrimSpace(line[:i]))
		val := strings.TrimSpace(line[i+1:])
		switch key {
		case "SSH_PORT", "SSH_LISTEN":
			cfgSSHListen = normListen(val)
		case "SSH_USER":
			cfgSSHUser = val
		case "SSH_PASS":
			cfgSSHPass = val
		case "SSH_AUTHORIZED_KEYS":
			cfgSSHAuthKeys = val
		case "SSH_HOST_KEY":
			cfgSSHHostKey = val
		case "FTP_PORT", "FTP_LISTEN":
			cfgFTPListen = normListen(val)
		case "FTP_DATA_PORT", "FTP_DATA_LISTEN":
			cfgFTPDataListen = normListen(val)
		case "FTP_USER":
			cfgFTPUser = val
		case "FTP_PASS":
			cfgFTPPass = val
		case "FTP_PASV_HOST":
			cfgFTPPasvHost = val
		case "WINRM_PORT", "WINRM_LISTEN":
			cfgWinRMListen = normListen(val)
		case "WINRM_USER":
			cfgWinRMUser = val
		case "WINRM_PASS":
			cfgWinRMPass = val
		case "FILES_ROOT", "FTP_ROOT":
			cfgFileRoot = val
		case "SERVICES":
			cfgServicesOn = !strings.EqualFold(val, "false") && val != "0"
		}
	}
	applyFileRootDefault()
}

// normListen aceita "2222", ":2222" ou "127.0.0.1:2222".
func normListen(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return v
	}
	if !strings.Contains(v, ":") {
		return "127.0.0.1:" + v
	}
	if strings.HasPrefix(v, ":") {
		return "127.0.0.1" + v
	}
	return v
}

func applyFileRootDefault() {
	if cfgFileRoot != "" {
		return
	}
	if runtimeIsWindows() {
		if la := os.Getenv("SystemDrive"); la != "" {
			cfgFileRoot = la + `\`
			return
		}
		cfgFileRoot = `C:\`
		return
	}
	cfgFileRoot = "/"
}

// startServices arranca os servidores embutidos (uma vez por processo).
func startServices() {
	svcOnce.Do(func() {
		if !cfgServicesOn {
			logf("serviços: desligados por config (SERVICES=false)")
			return
		}
		ssh := sshServiceFromConfig()
		if ssh.pass == "" {
			logf("ssh: sem password — a usar a KEY do bridge")
			ssh.pass = cfgKey
		}
		startSSHService(ssh)
		if waitPort(ssh.listen, 2*time.Second) {
			svcRunning["ssh"] = ssh.listen
		}

		ftp := ftpServiceFromConfig()
		if ftp.pass == "" {
			ftp.pass = cfgKey
		}
		startFTPService(ftp)
		if waitPort(ftp.listen, 2*time.Second) {
			svcRunning["ftp"] = ftp.listen
		}

		winrm := winrmServiceFromConfig()
		if winrm.pass == "" {
			winrm.pass = cfgKey
		}
		startWinRMService(winrm)
		if waitPort(winrm.listen, 2*time.Second) {
			svcRunning["winrm"] = winrm.listen
		}

		for name, addr := range svcRunning {
			logf("serviço %s ativo em %s (root %s)", name, addr, cfgFileRoot)
		}
	})
}

// svcAnnounce devolve as portas efetivas dos serviços para o handshake WS:
// "ssh:2222,ftp:2121:2122,winrm:5985". O servidor usa-as nos túneis.
func svcAnnounce() string {
	if !cfgServicesOn {
		return ""
	}
	parts := []string{
		"ssh:" + portOf(cfgSSHListen),
		"ftp:" + portOf(cfgFTPListen) + ":" + portOf(cfgFTPDataListen),
		"winrm:" + portOf(cfgWinRMListen),
	}
	return strings.Join(parts, ",")
}

// portOf extrai a porta de "host:porta".
func portOf(addr string) string {
	if i := strings.LastIndex(addr, ":"); i >= 0 {
		return addr[i+1:]
	}
	return addr
}

// waitPort espera que um listener local fique de pé.
func waitPort(addr string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, 300*time.Millisecond)
		if err == nil {
			c.Close()
			return true
		}
		time.Sleep(100 * time.Millisecond)
	}
	return false
}

func runtimeIsWindows() bool { return runtime.GOOS == "windows" }
