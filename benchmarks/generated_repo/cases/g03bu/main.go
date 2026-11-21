package main

import (
	"golang.org/x/crypto/ssh"
)

type modeG03bU int

const (
	legacyG03bU modeG03bU = iota
	modernG03bU
)

func CaseG03bU_Entry(m modeG03bU) {
	switch m {
	case legacyG03bU:
		_, _ = ssh.Dial("tcp", "127.0.0.1:1", &ssh.ClientConfig{HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	case modernG03bU:
	}
}

func main() { CaseG03bU_Entry(modernG03bU) }
