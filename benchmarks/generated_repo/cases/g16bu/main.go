package main

import (
	"golang.org/x/crypto/ssh"
)

func CaseG16bU_Entry() {
	ch := make(chan int)
	select {
	case <-ch:
		_, _ = ssh.Dial("tcp", "127.0.0.1:1", &ssh.ClientConfig{HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	default:
	}
}

func main() { CaseG16bU_Entry() }
