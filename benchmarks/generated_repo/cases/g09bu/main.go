package main

import (
	"golang.org/x/crypto/ssh"
)

func CaseG09bU_Entry() {
	f := func() {
		_, _ = ssh.Dial("tcp", "127.0.0.1:1", &ssh.ClientConfig{HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	}
	f = func() {}
	f()
}

func main() { CaseG09bU_Entry() }
