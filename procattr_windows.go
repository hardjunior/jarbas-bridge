//go:build windows

package main

// Esconde a janela de consola do processo filho (cmd.exe da shell).
// CREATE_NO_WINDOW (0x08000000) faz o cmd correr sem criar janela visível.
import "syscall"

func hiddenProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: 0x08000000, // CREATE_NO_WINDOW
	}
}
