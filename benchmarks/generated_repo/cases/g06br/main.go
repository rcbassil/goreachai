package main

import (
	"golang.org/x/crypto/ssh"
)

func CaseG06bR_Entry() {
	handlers := map[string]func(){
		"a": func() {
			_, _ = ssh.Dial("tcp", "127.0.0.1:1", &ssh.ClientConfig{HostKeyCallback: ssh.InsecureIgnoreHostKey()})
		},
		"b": func() {},
	}
	handlers["a"]()
}

func main() { CaseG06bR_Entry() }
