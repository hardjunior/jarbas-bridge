//go:build !windows

package main

import (
	"os/exec"
	"syscall"
)

// relaunch: relança o executável instalado desanexado (novo grupo de sessão)
func relaunch(target string, args []string) {
	cmd := exec.Command(target, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		logf("self-install: relançar falhou (%v)", err)
	}
}
