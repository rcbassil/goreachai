package main

import (
	"golang.org/x/crypto/ssh"
)

const earlyG08bR = false

func CaseG08bR_Entry() {
	if earlyG08bR {
		return
	}
	defer func() {
		_ = recover()
		_, _ = ssh.Dial("tcp", "127.0.0.1:1", &ssh.ClientConfig{HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	}()
	panic("stop")
}

func main() { CaseG08bR_Entry() }
