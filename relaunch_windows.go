//go:build windows

package main

import "os/exec"

// relaunch: relança o executável instalado (processo independente)
func relaunch(target string, args []string) {
	cmd := exec.Command(target, args...)
	if err := cmd.Start(); err != nil {
		logf("self-install: relançar falhou (%v)", err)
	}
}
