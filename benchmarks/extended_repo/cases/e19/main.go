package main

import (
	"golang.org/x/crypto/ssh"
)

type mode int

const (
	legacy mode = iota
	modern
)

func CaseE19_SSHPath(m mode) {
	switch m {
	case legacy:
		_, _ = ssh.Dial("tcp", "127.0.0.1:1", &ssh.ClientConfig{HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	case modern:
	}
}

func main() { CaseE19_SSHPath(modern) }
