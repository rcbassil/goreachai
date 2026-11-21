package main

import (
	"golang.org/x/crypto/ssh"
)

func CaseG09bR_Entry() {
	f := func() {
		_, _ = ssh.Dial("tcp", "127.0.0.1:1", &ssh.ClientConfig{HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	}
	// f is called as it was defined
	f()
}

func main() { CaseG09bR_Entry() }
