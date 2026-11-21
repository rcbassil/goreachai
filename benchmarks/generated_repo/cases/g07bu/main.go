package main

import (
	"golang.org/x/crypto/ssh"
)

type runnerG07bU interface{ Run() }

type realG07bU struct{}

func (realG07bU) Run() {
	_, _ = ssh.Dial("tcp", "127.0.0.1:1", &ssh.ClientConfig{HostKeyCallback: ssh.InsecureIgnoreHostKey()})
}

type noopG07bU struct{}

func (noopG07bU) Run() {}

func CaseG07bU_Entry(r runnerG07bU) { r.Run() }

func main() { CaseG07bU_Entry(noopG07bU{}) }
