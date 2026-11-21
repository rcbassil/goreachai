package main

import (
	"golang.org/x/crypto/ssh"
)

var enabledG11bR bool

func init() { enabledG11bR = true }

func CaseG11bR_Entry() {
	if enabledG11bR {
		_, _ = ssh.Dial("tcp", "127.0.0.1:1", &ssh.ClientConfig{HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	}
}

func main() { CaseG11bR_Entry() }
