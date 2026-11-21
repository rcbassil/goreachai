package main

import (
	"golang.org/x/crypto/ssh"
)

const earlyG08bU = true

func CaseG08bU_Entry() {
	if earlyG08bU {
		return
	}
	defer func() {
		_ = recover()
		_, _ = ssh.Dial("tcp", "127.0.0.1:1", &ssh.ClientConfig{HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	}()
	panic("stop")
}

func main() { CaseG08bU_Entry() }
