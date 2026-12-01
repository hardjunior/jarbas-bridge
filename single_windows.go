//go:build windows

package main

// single-instance lock no Windows: named mutex "Global\JarbasBridgeClient".
// Cria o mutex; se já existir (ERROR_ALREADY_EXISTS), outra instância está a
// correr e esta deve sair imediatamente — sem abrir janela nem duplicar na mesh.
// O mutex é libertado automaticamente pelo OS quando o processo morre.

import (
	"fmt"
	"syscall"
	"unsafe"
)

var (
	kernel32          = syscall.NewLazyDLL("kernel32.dll")
	procCreateMutexW  = kernel32.NewProc("CreateMutexW")
	procCloseHandle   = kernel32.NewProc("CloseHandle")
	mutexName         = "Global\\JarbasBridgeClient"
	instanceHandle    uintptr
	singleInstanceErr error
)

const errorAlreadyExists = 183 // ERROR_ALREADY_EXISTS

// acquireSingleInstance tenta obter o mutex de instância única.
// Retorna true se esta é a PRIMEIRA instância; false se já existe outra.
func acquireSingleInstance() bool {
	namePtr, err := syscall.UTF16PtrFromString(mutexName)
	if err != nil {
		singleInstanceErr = err
		return false
	}
	handle, _, callErr := procCreateMutexW.Call(0, 0, uintptr(unsafe.Pointer(namePtr)))
	if handle == 0 {
		singleInstanceErr = fmt.Errorf("CreateMutexW falhou: %v", callErr)
		return false
	}
	if callErr != nil {
		// Se o mutex já existia, callErr == ERROR_ALREADY_EXISTS (não é erro fatal,
		// apenas indica que outra instância está viva)
		if errno, ok := callErr.(syscall.Errno); ok && errno == errorAlreadyExists {
			procCloseHandle.Call(handle)
			singleInstanceErr = fmt.Errorf("outra instância já está a correr")
			return false
		}
	}
	instanceHandle = handle
	return true
}

func releaseSingleInstance() {
	if instanceHandle != 0 {
		procCloseHandle.Call(instanceHandle)
		instanceHandle = 0
	}
}
