package main

import (
	"golang.org/x/crypto/ssh"
)

func CaseG04bR_Entry() {
	for i := 0; i < 1; i++ {
		_, _ = ssh.Dial("tcp", "127.0.0.1:1", &ssh.ClientConfig{HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	}
}

func main() { CaseG04bR_Entry() }
