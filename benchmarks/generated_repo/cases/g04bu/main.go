package main

import (
	"golang.org/x/crypto/ssh"
)

func CaseG04bU_Entry() {
	for i := 0; i < 0; i++ {
		_, _ = ssh.Dial("tcp", "127.0.0.1:1", &ssh.ClientConfig{HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	}
}

func main() { CaseG04bU_Entry() }
