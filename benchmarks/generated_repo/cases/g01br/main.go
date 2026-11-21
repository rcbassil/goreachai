package main

import (
	"golang.org/x/crypto/ssh"
)

const enabledG01bR = true

func CaseG01bR_Entry() {
	if enabledG01bR {
		_, _ = ssh.Dial("tcp", "127.0.0.1:1", &ssh.ClientConfig{HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	}
}

func main() { CaseG01bR_Entry() }
