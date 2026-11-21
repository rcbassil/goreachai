package main

import (
	"golang.org/x/crypto/ssh"
)

type modeG03bR int

const (
	legacyG03bR modeG03bR = iota
	modernG03bR
)

func CaseG03bR_Entry(m modeG03bR) {
	switch m {
	case legacyG03bR:
		_, _ = ssh.Dial("tcp", "127.0.0.1:1", &ssh.ClientConfig{HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	case modernG03bR:
	}
}

func main() { CaseG03bR_Entry(legacyG03bR) }
