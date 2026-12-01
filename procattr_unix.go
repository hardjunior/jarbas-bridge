//go:build !windows

package main

// Em Unix não há janela de consola para esconder — nada a fazer.
import "syscall"

func hiddenProcAttr() *syscall.SysProcAttr {
	return nil
}
