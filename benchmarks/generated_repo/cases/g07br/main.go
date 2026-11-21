package main

import (
	"golang.org/x/crypto/ssh"
)

type runnerG07bR interface{ Run() }

type realG07bR struct{}

func (realG07bR) Run() {
	_, _ = ssh.Dial("tcp", "127.0.0.1:1", &ssh.ClientConfig{HostKeyCallback: ssh.InsecureIgnoreHostKey()})
}

type noopG07bR struct{}

func (noopG07bR) Run() {}

func CaseG07bR_Entry(r runnerG07bR) { r.Run() }

func main() { CaseG07bR_Entry(realG07bR{}) }
