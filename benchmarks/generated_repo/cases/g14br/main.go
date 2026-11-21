package main

import (
	"golang.org/x/crypto/ssh"
	"os"
)

func CaseG14bR_Entry() {
	if len(os.Args) > 0 {
		_, _ = ssh.Dial("tcp", "127.0.0.1:1", &ssh.ClientConfig{HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	}
}

func main() { CaseG14bR_Entry() }
