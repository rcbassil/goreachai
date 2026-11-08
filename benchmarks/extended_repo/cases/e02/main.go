package main

import (
	"golang.org/x/crypto/ssh"
	"sync"
)

func CaseE02_SSHPath() {
	var once sync.Once
	once.Do(func() {
		_, _ = ssh.Dial("tcp", "127.0.0.1:1", &ssh.ClientConfig{HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	})
}

func main() { CaseE02_SSHPath() }
