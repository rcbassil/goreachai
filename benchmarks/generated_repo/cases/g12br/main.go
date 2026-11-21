package main

import (
	"golang.org/x/crypto/ssh"
)

func limitG12bR() int { return 20 }

func CaseG12bR_Entry() {
	if limitG12bR() > 10 {
		_, _ = ssh.Dial("tcp", "127.0.0.1:1", &ssh.ClientConfig{HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	}
}

func main() { CaseG12bR_Entry() }
