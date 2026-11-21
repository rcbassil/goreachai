package main

import (
	"golang.org/x/crypto/ssh"
)

func CaseG16bR_Entry() {
	ch := make(chan int, 1)
	ch <- 1
	select {
	case <-ch:
		_, _ = ssh.Dial("tcp", "127.0.0.1:1", &ssh.ClientConfig{HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	default:
	}
}

func main() { CaseG16bR_Entry() }
