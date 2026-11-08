package main

import (
	"golang.org/x/crypto/ssh"
	"os"
)

func CaseE27_SSHPath() {
	if len(os.Args) > 5 {
		_, _ = ssh.Dial("tcp", "127.0.0.1:1", &ssh.ClientConfig{HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	}
}

func main() { CaseE27_SSHPath() }
