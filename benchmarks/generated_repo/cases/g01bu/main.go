package main

import (
	"golang.org/x/crypto/ssh"
)

const enabledG01bU = false

func CaseG01bU_Entry() {
	if enabledG01bU {
		_, _ = ssh.Dial("tcp", "127.0.0.1:1", &ssh.ClientConfig{HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	}
}

func main() { CaseG01bU_Entry() }
