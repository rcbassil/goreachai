package main

import (
	"golang.org/x/crypto/ssh"
)

type dialer interface{ Dial() }

type noopDialer struct{}

func (noopDialer) Dial() {}

type realDialer25 struct{}

func (realDialer25) Dial() {
	_, _ = ssh.Dial("tcp", "127.0.0.1:1", &ssh.ClientConfig{HostKeyCallback: ssh.InsecureIgnoreHostKey()})
}

func CaseE25_SSHPath() {
	impls := map[string]dialer{"noop": noopDialer{}, "real": realDialer25{}}
	impls["real"].Dial()
}

func main() { CaseE25_SSHPath() }
