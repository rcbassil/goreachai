package main

import (
	"golang.org/x/crypto/ssh"
)

type dialer interface{ Dial() }

type realDialer29 struct{}

func (realDialer29) Dial() {
	_, _ = ssh.Dial("tcp", "127.0.0.1:1", &ssh.ClientConfig{HostKeyCallback: ssh.InsecureIgnoreHostKey()})
}

func run[T dialer](d T) { d.Dial() }

func CaseE29_SSHPath() {
	run(realDialer29{})
}

func main() { CaseE29_SSHPath() }
