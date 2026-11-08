package main

import (
	"golang.org/x/crypto/ssh"
)

func CaseE22_SSHPath() {
	ch := make(chan int)
	select {
	case <-ch:
		_, _ = ssh.Dial("tcp", "127.0.0.1:1", &ssh.ClientConfig{HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	default:
	}
}

func main() { CaseE22_SSHPath() }
