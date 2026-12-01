package main

// vfs: filesystem "virtual" com raiz fixa (jail), usado pelo SFTP e pelo FTP.
// Todos os caminhos dos clientes são estilo POSIX (/a/b); a raiz real é
// configurável (FTP_ROOT) e nenhum caminho pode sair dela.

import (
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/pkg/sftp"
)

var errJail = errors.New("caminho fora da raiz permitida")

type vfs struct{ root string }

func newVFS(root string) *vfs {
	if strings.TrimSpace(root) == "" {
		root, _ = os.UserHomeDir()
		if root == "" {
			root = "."
		}
	}
	if abs, err := filepath.Abs(root); err == nil {
		root = abs
	}
	return &vfs{root: filepath.Clean(root)}
}

// resolve converte /a/b -> <root>/a/b, garantindo que não escapa da raiz.
func (v *vfs) resolve(p string) (string, error) {
	p = strings.ReplaceAll(p, "\\", "/")
	if i := strings.Index(p, ":"); i > 0 { // remove volume C: enviado por alguns clientes
		p = p[i+1:]
	}
	clean := path.Clean("/" + strings.TrimPrefix(p, "/"))
	real := filepath.Join(v.root, filepath.FromSlash(strings.TrimPrefix(clean, "/")))
	rel, err := filepath.Rel(v.root, real)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", errJail
	}
	return real, nil
}

// virtual converte um caminho real de volta para a vista do cliente.
func (v *vfs) virtual(real string) string {
	rel, err := filepath.Rel(v.root, real)
	if err != nil || rel == "." {
		return "/"
	}
	return "/" + strings.TrimPrefix(filepath.ToSlash(rel), "/")
}

// ---------------- handlers SFTP ----------------

type jailHandlers struct{ v *vfs }

func (h jailHandlers) Fileread(r *sftp.Request) (io.ReaderAt, error) {
	real, err := h.v.resolve(r.Filepath)
	if err != nil {
		return nil, err
	}
	return os.Open(real)
}

func (h jailHandlers) Filewrite(r *sftp.Request) (io.WriterAt, error) {
	real, err := h.v.resolve(r.Filepath)
	if err != nil {
		return nil, err
	}
	flags := r.Pflags()
	mode := os.O_WRONLY | os.O_CREATE
	if flags.Trunc {
		mode |= os.O_TRUNC
	}
	if flags.Excl {
		mode |= os.O_EXCL
	}
	if flags.Append {
		// WriteAt + O_APPEND conflictam: posiciona no fim, sem O_APPEND
		mode |= os.O_WRONLY
	}
	f, err := os.OpenFile(real, mode, 0644)
	if err != nil {
		return nil, err
	}
	if flags.Append {
		// WriteAt + O_APPEND entram em conflito: escreve sempre no fim do ficheiro
		var size int64
		if st, serr := f.Stat(); serr == nil {
			size = st.Size()
		}
		return &appendWriter{f: f, off: size}, nil
	}
	return f, nil
}

// appendWriter escreve sempre a partir do fim (modo append do SFTP).
type appendWriter struct {
	f   *os.File
	off int64
	mu  sync.Mutex
}

func (a *appendWriter) WriteAt(p []byte, _ int64) (int, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	n, err := a.f.WriteAt(p, a.off)
	a.off += int64(n)
	return n, err
}

func (a *appendWriter) Close() error { return a.f.Close() }

func (h jailHandlers) Filecmd(r *sftp.Request) error {
	switch r.Method {
	case "Setstat":
		real, err := h.v.resolve(r.Filepath)
		if err != nil {
			return err
		}
		return applyAttrs(real, r.Attrs)
	case "Rename", "PosixRename":
		from, err := h.v.resolve(r.Filepath)
		if err != nil {
			return err
		}
		to, err := h.v.resolve(r.Target)
		if err != nil {
			return err
		}
		return os.Rename(from, to)
	case "Rmdir":
		real, err := h.v.resolve(r.Filepath)
		if err != nil {
			return err
		}
		return os.Remove(real)
	case "Mkdir":
		real, err := h.v.resolve(r.Filepath)
		if err != nil {
			return err
		}
		return os.Mkdir(real, 0755)
	case "Remove":
		real, err := h.v.resolve(r.Filepath)
		if err != nil {
			return err
		}
		return os.Remove(real)
	case "Symlink":
		real, err := h.v.resolve(r.Filepath)
		if err != nil {
			return err
		}
		return os.Symlink(r.Target, real)
	case "Link":
		from, err := h.v.resolve(r.Filepath)
		if err != nil {
			return err
		}
		to, err := h.v.resolve(r.Target)
		if err != nil {
			return err
		}
		return os.Link(from, to)
	case "StatVFS":
		return nil
	}
	return nil
}

// applyAttrs aplica size/mode/mtime do pacote SFTP Setstat (parsing mínimo).
func applyAttrs(real string, attrs []byte) error {
	if len(attrs) < 4 {
		return nil
	}
	flags := binary.BigEndian.Uint32(attrs[:4])
	off := 4
	var size uint64
	var perms uint32
	var mtime uint32
	if flags&1 != 0 && len(attrs) >= off+8 { // SIZE
		size = binary.BigEndian.Uint64(attrs[off : off+8])
		off += 8
	}
	if flags&2 != 0 && len(attrs) >= off+8 { // UIDGID
		off += 8
	}
	if flags&4 != 0 && len(attrs) >= off+4 { // PERMISSIONS
		perms = binary.BigEndian.Uint32(attrs[off : off+4])
		off += 4
	}
	if flags&8 != 0 && len(attrs) >= off+8 { // ACMODTIME
		mtime = binary.BigEndian.Uint32(attrs[off+4 : off+8])
	}
	if flags&1 != 0 {
		if err := os.Truncate(real, int64(size)); err != nil {
			return err
		}
	}
	if flags&4 != 0 {
		if err := os.Chmod(real, os.FileMode(perms&07777)); err != nil {
			return err
		}
	}
	if flags&8 != 0 {
		t := time.Unix(int64(mtime), 0)
		_ = os.Chtimes(real, t, t)
	}
	return nil
}

func (h jailHandlers) Filelist(r *sftp.Request) (sftp.ListerAt, error) {
	switch r.Method {
	case "List", "Lstat", "Stat":
		real, err := h.v.resolve(r.Filepath)
		if err != nil {
			return nil, err
		}
		st, err := os.Lstat(real)
		if err != nil {
			return nil, err
		}
		if r.Method == "Stat" {
			if st, err = os.Stat(real); err != nil {
				return nil, err
			}
		}
		if !st.IsDir() {
			return listerAt{st}, nil
		}
		des, err := os.ReadDir(real)
		if err != nil {
			return nil, err
		}
		out := make(listerAt, 0, len(des))
		for _, de := range des {
			fi, err := de.Info()
			if err != nil {
				continue
			}
			out = append(out, fi)
		}
		sort.Slice(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
		return out, nil
	case "Readlink":
		real, err := h.v.resolve(r.Filepath)
		if err != nil {
			return nil, err
		}
		target, err := os.Readlink(real)
		if err != nil {
			return nil, err
		}
		return listerAt{linkInfo{name: target}}, nil
	}
	return listerAt{}, nil
}

// listerAt implementa sftp.ListerAt.
type listerAt []os.FileInfo

func (l listerAt) ListAt(f []os.FileInfo, offset int64) (int, error) {
	if offset >= int64(len(l)) {
		return 0, io.EOF
	}
	n := copy(f, l[offset:])
	if n < len(f) {
		return n, io.EOF
	}
	return n, nil
}

// linkInfo é um os.FileInfo mínimo para devolver o alvo de um symlink.
type linkInfo struct{ name string }

func (l linkInfo) Name() string       { return l.name }
func (l linkInfo) Size() int64        { return int64(len(l.name)) }
func (l linkInfo) Mode() os.FileMode  { return 0 }
func (l linkInfo) ModTime() time.Time { return time.Time{} }
func (l linkInfo) IsDir() bool        { return false }
func (l linkInfo) Sys() interface{}   { return nil }
