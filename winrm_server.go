package main

// Servidor WinRM (subconjunto WSMan) embutido no bridge-client.
// Permite `winrm`/pywinrm/Ansible contra o dispositivo sem lá instalar nada.
// Implementa: Identify, Create shell, CommandLine, Receive, Signal, Delete —
// suficiente para execução de comandos e PowerShell remoto.
//
// Auth: HTTP Basic (WINRM_USER/WINRM_PASS). Porta WINRM_PORT (default 5985).

import (
	"bytes"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	nsSoap       = "http://www.w3.org/2003/05/soap-envelope"
	nsWsman      = "http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"
	nsRsp        = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell"
	nsWsa        = "http://schemas.xmlsoap.org/ws/2004/08/addressing"
	nsXsi        = "http://www.w3.org/2001/XMLSchema-instance"
	cmdStateDone = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done"
)

type winrmService struct {
	listen string
	user   string
	pass   string
	root   string
	mu     sync.Mutex
	shells map[string]*wsShell
}

type wsShell struct {
	id   string
	mu   sync.Mutex
	cmds map[string]*wsCommand
}

type wsCommand struct {
	id       string
	proc     *exec.Cmd
	mu       sync.Mutex
	out      bytes.Buffer
	errb     bytes.Buffer
	done     bool
	exitCode int
	started  time.Time
}

var winrmSvc *winrmService

func startWinRMService(c *winrmService) {
	if c.user == "" {
		c.user = "bridge"
	}
	if c.pass == "" {
		c.pass = cfgKey
	}
	c.shells = map[string]*wsShell{}
	winrmSvc = c
	mux := http.NewServeMux()
	mux.HandleFunc("/wsman", c.handle)
	ln, err := net.Listen("tcp", c.listen)
	if err != nil {
		logf("winrm: listen %s: %v", c.listen, err)
		return
	}
	go func() {
		srv := &http.Server{Handler: mux, ReadHeaderTimeout: 30 * time.Second}
		if err := srv.Serve(ln); err != nil {
			logf("winrm: servidor terminou: %v", err)
		}
	}()
	logf("winrm: a escutar em %s (user=%s)", c.listen, c.user)
}

func winrmServiceFromConfig() *winrmService {
	return &winrmService{
		listen: cfgWinRMListen,
		user:   cfgWinRMUser,
		pass:   cfgWinRMPass,
		root:   cfgFileRoot,
	}
}

// ---------------- XML helpers ----------------

type xnode struct {
	Name     xml.Name
	Attr     []xml.Attr
	Text     string
	Children []*xnode
}

func parseXML(data []byte) (*xnode, error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	var root *xnode
	var stack []*xnode
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			n := &xnode{Name: t.Name, Attr: t.Attr}
			if len(stack) > 0 {
				parent := stack[len(stack)-1]
				parent.Children = append(parent.Children, n)
			} else {
				root = n
			}
			stack = append(stack, n)
		case xml.EndElement:
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		case xml.CharData:
			if len(stack) > 0 {
				stack[len(stack)-1].Text += string(t)
			}
		}
	}
	if root == nil {
		return nil, fmt.Errorf("XML vazio")
	}
	return root, nil
}

func (n *xnode) find(local string) *xnode {
	if n == nil {
		return nil
	}
	if n.Name.Local == local {
		return n
	}
	for _, c := range n.Children {
		if r := c.find(local); r != nil {
			return r
		}
	}
	return nil
}

func (n *xnode) findAll(local string) []*xnode {
	var out []*xnode
	var walk func(*xnode)
	walk = func(x *xnode) {
		if x.Name.Local == local {
			out = append(out, x)
		}
		for _, c := range x.Children {
			walk(c)
		}
	}
	if n != nil {
		walk(n)
	}
	return out
}

// attrDeep procura um atributo no próprio nó e em todos os descendentes.
func (n *xnode) attrDeep(local string) string {
	if v := n.attr(local); v != "" {
		return v
	}
	for _, c := range n.Children {
		if v := c.attrDeep(local); v != "" {
			return v
		}
	}
	return ""
}

func (n *xnode) attr(local string) string {
	for _, a := range n.Attr {
		if a.Name.Local == local {
			return a.Value
		}
	}
	return ""
}

func (n *xnode) selector(name string) string {
	for _, s := range n.findAll("Selector") {
		if strings.EqualFold(s.attr("Name"), name) {
			return strings.TrimSpace(s.Text)
		}
	}
	// alguns clientes mandam o id como atributo direto (ex: <rsp:Signal CommandId="...">)
	if v := n.attrDeep(name); v != "" {
		return strings.TrimSpace(v)
	}
	return ""
}

// ---------------- HTTP / WSMan ----------------

func (c *winrmService) handle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !c.checkAuth(r) {
		w.Header().Set("WWW-Authenticate", `Basic realm="jarbas-bridge"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	if err != nil {
		http.Error(w, "bad body", http.StatusBadRequest)
		return
	}
	root, err := parseXML(body)
	if err != nil {
		http.Error(w, "bad xml", http.StatusBadRequest)
		return
	}
	bodyNode := root.find("Body")
	if bodyNode == nil {
		http.Error(w, "sem Body", http.StatusBadRequest)
		return
	}
	action := bodyNode
	if len(bodyNode.Children) > 0 {
		action = bodyNode.Children[0]
	}
	// a ação verdadeira vem no header SOAP (a:Action); o Body pode estar vazio (Delete)
	op := ""
	if hdr := root.find("Header"); hdr != nil {
		if a := hdr.find("Action"); a != nil {
			uri := strings.TrimSpace(a.Text)
			if i := strings.LastIndex(uri, "/"); i >= 0 {
				op = uri[i+1:]
			} else {
				op = uri
			}
		}
	}
	if op == "" {
		op = action.Name.Local
	}
	relatesTo := ""
	if hdr := root.find("Header"); hdr != nil {
		if mid := hdr.find("MessageID"); mid != nil {
			relatesTo = strings.TrimSpace(mid.Text)
		}
	}
	var payload string

	switch op {
	case "Identify":
		payload = c.identifyXML()
	case "Create":
		payload = c.createShell()
	case "Shell", "CommandLine":
		payload = c.createCommand(root, action)
	case "Command":
		payload = c.createCommand(root, action)
	case "Receive":
		payload = c.receive(root, action)
	case "Send":
		payload = `<rsp:SendResponse/>`
	case "Signal":
		payload = c.signal(root, action)
	case "Delete":
		payload = c.deleteShell(root)
	case "Get", "Put", "Enumerate", "Pull", "Release":
		payload = faultXML(nsWsman, "NotSupported", "Operação não suportada neste bridge")
	default:
		payload = faultXML(nsWsman, "NotSupported", "Ação desconhecida: "+op)
	}
	w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
	w.WriteHeader(http.StatusOK)
	io.WriteString(w, envelopeXML(payload, relatesTo))
}

func (c *winrmService) checkAuth(r *http.Request) bool {
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Basic ") {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(h[6:]))
	if err != nil {
		return false
	}
	parts := strings.SplitN(string(raw), ":", 2)
	if len(parts) != 2 {
		return false
	}
	return parts[0] == c.user && parts[1] == c.pass
}

func envelopeXML(payload, relatesTo string) string {
	header := ""
	if relatesTo != "" {
		header = `<a:RelatesTo>` + xmlEscape(relatesTo) + `</a:RelatesTo>`
	}
	return `<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="` + nsSoap + `" xmlns:a="` + nsWsa + `" xmlns:w="` + nsWsman + `" xmlns:rsp="` + nsRsp + `" xmlns:xsi="` + nsXsi + `">
<s:Header>` + header + `</s:Header>
<s:Body>` + payload + `</s:Body>
</s:Envelope>`
}

func faultXML(ns, code, msg string) string {
	return `<s:Fault><s:Code><s:Value>s:Sender</s:Value></s:Code><s:Reason><s:Text xml:lang="en-US">` +
		xmlEscape(msg) + `</s:Text></s:Reason><s:Detail><f:WSManFault xmlns:f="` + ns + `" Code="` + code + `"/></s:Detail></s:Fault>`
}

func xmlEscape(s string) string {
	var b bytes.Buffer
	xml.EscapeText(&b, []byte(s))
	return b.String()
}

func (c *winrmService) identifyXML() string {
	return `<wsmid:IdentifyResponse xmlns:wsmid="http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd">` +
		`<wsmid:ProtocolVersion>http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd</wsmid:ProtocolVersion>` +
		`<wsmid:ProductVendor>Jarbas Bridge</wsmid:ProductVendor>` +
		`<wsmid:ProductVersion>1.0</wsmid:ProductVersion>` +
		`<wsmid:SecurityProfiles><wsmid:SecurityProfileName>http://schemas.dmtf.org/wbem/wsman/1/wsman/secprofile/http/basic</wsmid:SecurityProfileName></wsmid:SecurityProfiles>` +
		`</wsmid:IdentifyResponse>`
}

func newOpaqueID(prefix string) string {
	b := make([]byte, 16)
	f, err := os.Open("/dev/urandom")
	if err == nil {
		f.Read(b)
		f.Close()
	} else {
		copy(b, []byte(fmt.Sprintf("%d", time.Now().UnixNano())))
	}
	return fmt.Sprintf("%s-%s-%d", prefix, strings.ToUpper(fmt.Sprintf("%X", b[:8])), time.Now().UnixNano()%100000)
}

func (c *winrmService) createShell() string {
	id := newOpaqueID("shell")
	sh := &wsShell{id: id, cmds: map[string]*wsCommand{}}
	c.mu.Lock()
	c.shells[id] = sh
	c.mu.Unlock()
	return `<x:ResourceCreated xmlns:x="http://schemas.xmlsoap.org/ws/2004/09/transfer">` +
		`<a:ReferenceParameters><w:SelectorSet><w:Selector Name="ShellId">` + id + `</w:Selector></w:SelectorSet></a:ReferenceParameters>` +
		`</x:ResourceCreated>` +
		`<rsp:Shell xmlns:rsp="` + nsRsp + `">` +
		`<rsp:ShellId>` + id + `</rsp:ShellId>` +
		`<rsp:ResourceUri>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd</rsp:ResourceUri>` +
		`<rsp:Owner>Jarbas Bridge</rsp:Owner>` +
		`<rsp:InputStreams>stdin</rsp:InputStreams>` +
		`<rsp:OutputStreams>stdout stderr</rsp:OutputStreams>` +
		`<rsp:IdleTimeOut>PT180S</rsp:IdleTimeOut>` +
		`</rsp:Shell>`
}

func (c *winrmService) shellBySelector(n *xnode) *wsShell {
	id := n.selector("ShellId")
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.shells[id]
}

func (c *winrmService) createCommand(root, action *xnode) string {
	sh := c.shellBySelector(root)
	if sh == nil {
		return faultXML(nsRsp, "InvalidSelectors", "ShellId desconhecido")
	}
	cmdNode := action.find("Command")
	argsNode := action.find("Arguments")
	command := ""
	if cmdNode != nil {
		command = strings.TrimSpace(cmdNode.Text)
	}
	args := ""
	if argsNode != nil {
		args = strings.TrimSpace(argsNode.Text)
	}
	full := strings.TrimSpace(command + " " + args)
	full = strings.TrimPrefix(full, "\ufeff")
	if full == "" {
		return faultXML(nsRsp, "InvalidParameter", "Comando vazio")
	}
	wc := &wsCommand{id: newOpaqueID("cmd"), started: time.Now()}
	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.Command("cmd.exe", "/c", full)
		cmd.SysProcAttr = hiddenProcAttr()
	} else {
		cmd = exec.Command("/bin/sh", "-c", full)
	}
	if c.root != "" {
		cmd.Dir = c.root
	}
	cmd.Env = os.Environ()
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return faultXML(nsRsp, "InternalError", err.Error())
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return faultXML(nsRsp, "InternalError", err.Error())
	}
	if err := cmd.Start(); err != nil {
		return faultXML(nsRsp, "InternalError", err.Error())
	}
	wc.proc = cmd
	// os leitores têm de terminar ANTES de marcar Done: senão um comando rápido
	// devolve Done com os buffers ainda vazios e o cliente perde a saída.
	var readers sync.WaitGroup
	readers.Add(2)
	go func() {
		defer readers.Done()
		buf := make([]byte, 8192)
		for {
			n, err := stdout.Read(buf)
			if n > 0 {
				wc.mu.Lock()
				wc.out.Write(buf[:n])
				wc.mu.Unlock()
			}
			if err != nil {
				break
			}
		}
	}()
	go func() {
		defer readers.Done()
		buf := make([]byte, 8192)
		for {
			n, err := stderr.Read(buf)
			if n > 0 {
				wc.mu.Lock()
				wc.errb.Write(buf[:n])
				wc.mu.Unlock()
			}
			if err != nil {
				break
			}
		}
	}()
	go func() {
		readers.Wait()
		err := cmd.Wait()
		code := 0
		if err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				code = ee.ExitCode()
			} else {
				code = 1
			}
		}
		wc.mu.Lock()
		wc.done = true
		wc.exitCode = code
		wc.mu.Unlock()
	}()
	sh.mu.Lock()
	sh.cmds[wc.id] = wc
	sh.mu.Unlock()
	return `<x:ResourceCreated xmlns:x="http://schemas.xmlsoap.org/ws/2004/09/transfer">` +
		`<a:ReferenceParameters><w:SelectorSet><w:Selector Name="CommandId">` + wc.id + `</w:Selector></w:SelectorSet></a:ReferenceParameters>` +
		`</x:ResourceCreated>` +
		`<rsp:CommandResponse><rsp:CommandId>` + wc.id + `</rsp:CommandId></rsp:CommandResponse>`
}

func (c *winrmService) findCommand(root, action *xnode) *wsCommand {
	sh := c.shellBySelector(root)
	if sh == nil {
		return nil
	}
	id := action.selector("CommandId")
	if id == "" {
		id = action.attrDeep("CommandId")
	}
	sh.mu.Lock()
	defer sh.mu.Unlock()
	return sh.cmds[id]
}

func (c *winrmService) receive(root, action *xnode) string {
	wc := c.findCommand(root, action)
	if wc == nil {
		return faultXML(nsRsp, "InvalidSelectors", "CommandId desconhecido")
	}
	deadline := time.Now().Add(20 * time.Second)
	for {
		wc.mu.Lock()
		out := append([]byte(nil), wc.out.Bytes()...)
		errb := append([]byte(nil), wc.errb.Bytes()...)
		wc.out.Reset()
		wc.errb.Reset()
		done := wc.done
		code := wc.exitCode
		wc.mu.Unlock()
		if len(out) > 0 || len(errb) > 0 || done || time.Now().After(deadline) {
			var b strings.Builder
			b.WriteString(`<rsp:ReceiveResponse>`)
			if len(out) > 0 {
				b.WriteString(`<rsp:Stream Name="stdout" CommandId="` + wc.id + `">` + base64.StdEncoding.EncodeToString(out) + `</rsp:Stream>`)
			}
			if len(errb) > 0 {
				b.WriteString(`<rsp:Stream Name="stderr" CommandId="` + wc.id + `">` + base64.StdEncoding.EncodeToString(errb) + `</rsp:Stream>`)
			}
			if done {
				b.WriteString(`<rsp:CommandState CommandId="` + wc.id + `" State="` + cmdStateDone + `"><rsp:ExitCode>` + strconv.Itoa(code) + `</rsp:ExitCode></rsp:CommandState>`)
			} else {
				b.WriteString(`<rsp:CommandState CommandId="` + wc.id + `" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Running"/>`)
			}
			b.WriteString(`</rsp:ReceiveResponse>`)
			return b.String()
		}
		time.Sleep(120 * time.Millisecond)
	}
}

func (c *winrmService) signal(root, action *xnode) string {
	wc := c.findCommand(root, action)
	if wc == nil {
		return faultXML(nsRsp, "InvalidSelectors", "CommandId desconhecido")
	}
	if wc.proc != nil && wc.proc.Process != nil {
		wc.proc.Process.Kill()
	}
	return `<rsp:SignalResponse/>`
}

func (c *winrmService) deleteShell(root *xnode) string {
	id := root.selector("ShellId")
	c.mu.Lock()
	sh := c.shells[id]
	delete(c.shells, id)
	c.mu.Unlock()
	if sh != nil {
		sh.mu.Lock()
		for _, wc := range sh.cmds {
			if wc.proc != nil && wc.proc.Process != nil {
				wc.proc.Process.Kill()
			}
		}
		sh.mu.Unlock()
	}
	return `<rsp:DeleteResponse/>`
}
