package main

// Gestão de chaves de acesso (API/UI). A chave principal vem do config.txt
// (KEY=) e é a que os clientes usam no WebSocket; estas são chaves extra,
// nomeadas, criadas e revogadas pela UI — para browsers, scripts e máquinas.
//
//	GET    /api/keys            lista (sem revelar o valor)
//	POST   /api/keys            {"nome":"..."} → devolve a chave criada
//	DELETE /api/keys?nome=...   revoga

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

type keyEntry struct {
	Nome      string    `json:"nome"`
	Valor     string    `json:"valor"`
	Criada    time.Time `json:"criada"`
	UltimoUso time.Time `json:"ultimo_uso"`
}

var (
	keysMu      sync.Mutex
	keysMap     = map[string]*keyEntry{} // valor -> entrada
	keysFile    = "keys.json"
	keysSavedAt time.Time
)

func loadKeys() {
	data, err := os.ReadFile(keysFile)
	if err != nil {
		return
	}
	var lista []*keyEntry
	if json.Unmarshal(data, &lista) != nil {
		return
	}
	keysMu.Lock()
	defer keysMu.Unlock()
	for _, e := range lista {
		if e != nil && e.Valor != "" {
			keysMap[e.Valor] = e
		}
	}
}

func saveKeysLocked() {
	lista := make([]*keyEntry, 0, len(keysMap))
	for _, e := range keysMap {
		lista = append(lista, e)
	}
	sort.Slice(lista, func(i, j int) bool { return lista[i].Criada.Before(lista[j].Criada) })
	data, err := json.MarshalIndent(lista, "", "  ")
	if err != nil {
		return
	}
	tmp := keysFile + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err == nil {
		os.Rename(tmp, keysFile)
		keysSavedAt = time.Now()
	}
}

// keyValid aceita a chave do config e as chaves criadas na UI.
func keyValid(k string) bool {
	if k == "" {
		return false
	}
	if k == cfgKey {
		return true
	}
	keysMu.Lock()
	defer keysMu.Unlock()
	e, ok := keysMap[k]
	if !ok {
		return false
	}
	e.UltimoUso = time.Now()
	if time.Since(keysSavedAt) > time.Minute {
		saveKeysLocked() // grava no máximo 1x/min
	}
	return true
}

// requestKey extrai a chave do pedido (query ?key= ou header X-Key).
func requestKey(r *http.Request) string {
	if k := r.URL.Query().Get("key"); k != "" {
		return k
	}
	return r.Header.Get("X-Key")
}

func novaChave() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "brg_" + hex.EncodeToString([]byte(time.Now().Format(time.RFC3339Nano)))
	}
	return "brg_" + hex.EncodeToString(b)
}

func apiKeys(w http.ResponseWriter, r *http.Request) {
	if !apiAuth(r) {
		writeJSON(w, 403, map[string]string{"erro": "chave inválida"})
		return
	}
	switch r.Method {
	case http.MethodPost:
		var body struct{ Nome string }
		_ = json.NewDecoder(r.Body).Decode(&body)
		nome := strings.TrimSpace(body.Nome)
		if nome == "" {
			writeJSON(w, 400, map[string]string{"erro": "falta o nome"})
			return
		}
		e := &keyEntry{Nome: nome, Valor: novaChave(), Criada: time.Now()}
		keysMu.Lock()
		for _, x := range keysMap {
			if strings.EqualFold(x.Nome, nome) {
				keysMu.Unlock()
				writeJSON(w, 409, map[string]string{"erro": "já existe uma chave com esse nome"})
				return
			}
		}
		keysMap[e.Valor] = e
		saveKeysLocked()
		keysMu.Unlock()
		logfSrv("chave criada: %s", nome)
		writeJSON(w, 200, e) // devolvida uma única vez; a UI mostra para copiar
	case http.MethodDelete:
		nome := strings.TrimSpace(r.URL.Query().Get("nome"))
		if nome == "" {
			writeJSON(w, 400, map[string]string{"erro": "falta o nome"})
			return
		}
		keysMu.Lock()
		var alvo string
		for v, e := range keysMap {
			if strings.EqualFold(e.Nome, nome) {
				alvo = v
				break
			}
		}
		if alvo != "" {
			delete(keysMap, alvo)
			saveKeysLocked()
		}
		keysMu.Unlock()
		if alvo == "" {
			writeJSON(w, 404, map[string]string{"erro": "chave não encontrada"})
			return
		}
		logfSrv("chave revogada: %s", nome)
		writeJSON(w, 200, map[string]string{"status": "revogada", "nome": nome})
	default:
		if nome := strings.TrimSpace(r.URL.Query().Get("revelar")); nome != "" {
			keysMu.Lock()
			for _, e := range keysMap {
				if strings.EqualFold(e.Nome, nome) {
					v := e.Valor
					keysMu.Unlock()
					writeJSON(w, 200, map[string]string{"nome": nome, "valor": v})
					return
				}
			}
			keysMu.Unlock()
			writeJSON(w, 404, map[string]string{"erro": "chave não encontrada"})
			return
		}
		keysMu.Lock()
		lista := make([]map[string]interface{}, 0, len(keysMap)+1)
		lista = append(lista, map[string]interface{}{
			"nome": "(principal do config)", "principal": true,
			"valor": mascarar(cfgKey),
		})
		for _, e := range keysMap {
			lista = append(lista, map[string]interface{}{
				"nome":       e.Nome,
				"principal":  false,
				"valor":      mascarar(e.Valor),
				"criada":     e.Criada,
				"ultimo_uso": e.UltimoUso,
			})
		}
		keysMu.Unlock()
		writeJSON(w, 200, map[string]interface{}{"chaves": lista})
	}
}

func mascarar(k string) string {
	if len(k) <= 8 {
		return "••••"
	}
	return k[:4] + "…" + k[len(k)-4:]
}
