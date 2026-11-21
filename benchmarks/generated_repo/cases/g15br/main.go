package main

import (
	"golang.org/x/crypto/ssh"
	"os"
)

func CaseG15bR_Entry() {
	if os.Getenv("GOREACHAI_BENCH_G15bR") == "" {
		_, _ = ssh.Dial("tcp", "127.0.0.1:1", &ssh.ClientConfig{HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	}
}

func main() { CaseG15bR_Entry() }
