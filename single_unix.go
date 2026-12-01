//go:build !windows

package main

// single-instance lock em Unix (Linux/macOS/Termux): ficheiro lock + flock.
// flock é libertado automaticamente pelo kernel quando o processo morre
// (mesmo com SIGKILL), evitando locks órfãos.

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

var (
	lockFile         *os.File
	singleInstanceErr error
)

// acquireSingleInstance tenta obter o lock exclusivo.
// Retorna true se esta é a PRIMEIRA instância; false se já existe outra.
func acquireSingleInstance() bool {
	dir := canonicalDir()
	if dir == "" {
		return true // sem diretório canónico, não bloqueia (melhor que falso negativo)
	}
	if err := os.MkdirAll(dir, 0755); err != nil {
		return true
	}
	path := filepath.Join(dir, ".bridge.lock")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0644)
	if err != nil {
		singleInstanceErr = fmt.Errorf("abrir lock: %v", err)
		return true // não consegue criar lock — não bloqueia
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		singleInstanceErr = fmt.Errorf("outra instância já está a correr")
		return false
	}
	lockFile = f
	return true
}

func releaseSingleInstance() {
	if lockFile != nil {
		syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
		lockFile.Close()
		lockFile = nil
	}
}
