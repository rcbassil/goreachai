package main

import (
	"golang.org/x/crypto/ssh"
)

func CaseG10bR_Entry() {
	table := []func(){
		func() {},
		func() {
			_, _ = ssh.Dial("tcp", "127.0.0.1:1", &ssh.ClientConfig{HostKeyCallback: ssh.InsecureIgnoreHostKey()})
		},
	}
	table[1]()
}

func main() { CaseG10bR_Entry() }
