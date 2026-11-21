package main

import (
	"golang.org/x/crypto/ssh"
)

func CaseG05bU_Entry() {
	x := 5
	if x*x < 0 {
		_, _ = ssh.Dial("tcp", "127.0.0.1:1", &ssh.ClientConfig{HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	}
}

func main() { CaseG05bU_Entry() }
