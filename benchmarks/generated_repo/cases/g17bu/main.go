package main

import (
	"golang.org/x/crypto/ssh"
)

type callerG17bU interface{ Call() }

type yesG17bU struct{}

func (yesG17bU) Call() {
	_, _ = ssh.Dial("tcp", "127.0.0.1:1", &ssh.ClientConfig{HostKeyCallback: ssh.InsecureIgnoreHostKey()})
}

type noG17bU struct{}

func (noG17bU) Call() {}

func runG17bU[T callerG17bU](t T) { t.Call() }

func CaseG17bU_Entry() { runG17bU(noG17bU{}) }

func main() { CaseG17bU_Entry() }
