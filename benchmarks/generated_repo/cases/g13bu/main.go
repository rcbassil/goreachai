package main

import (
	"golang.org/x/crypto/ssh"
)

func CaseG13bU_Entry() {
	var v interface{} = 42
	if _, ok := v.(string); ok {
		_, _ = ssh.Dial("tcp", "127.0.0.1:1", &ssh.ClientConfig{HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	}
}

func main() { CaseG13bU_Entry() }
