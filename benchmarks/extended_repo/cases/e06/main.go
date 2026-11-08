package main

import (
	"golang.org/x/crypto/ssh"
)

func CaseE06_SSHPath() {
	done := true
	if done {
		return
	}
	defer func() {
		_, _ = ssh.Dial("tcp", "127.0.0.1:1", &ssh.ClientConfig{HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	}()
}

func main() { CaseE06_SSHPath() }
