package main

import (
	"golang.org/x/crypto/ssh"
)

func CaseG02bU_Entry(mode string) {
	if mode == "skip" {
		return
	}
	_, _ = ssh.Dial("tcp", "127.0.0.1:1", &ssh.ClientConfig{HostKeyCallback: ssh.InsecureIgnoreHostKey()})
}

func main() { CaseG02bU_Entry("skip") }
