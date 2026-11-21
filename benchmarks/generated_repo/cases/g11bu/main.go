package main

import (
	"golang.org/x/crypto/ssh"
)

var enabledG11bU bool

func init() { enabledG11bU = false }

func CaseG11bU_Entry() {
	if enabledG11bU {
		_, _ = ssh.Dial("tcp", "127.0.0.1:1", &ssh.ClientConfig{HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	}
}

func main() { CaseG11bU_Entry() }
