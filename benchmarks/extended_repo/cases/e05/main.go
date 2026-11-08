package main

import (
	"golang.org/x/crypto/ssh"
	"runtime"
)

func CaseE05_SSHPath() {
	if runtime.GOOS != "plan9" {
		_, _ = ssh.Dial("tcp", "127.0.0.1:1", &ssh.ClientConfig{HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	}
}

func main() { CaseE05_SSHPath() }
