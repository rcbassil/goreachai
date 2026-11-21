package main

import (
	"golang.org/x/crypto/ssh"
)

func limitG12bU() int { return 5 }

func CaseG12bU_Entry() {
	if limitG12bU() > 10 {
		_, _ = ssh.Dial("tcp", "127.0.0.1:1", &ssh.ClientConfig{HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	}
}

func main() { CaseG12bU_Entry() }
