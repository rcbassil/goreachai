package main

import (
	"golang.org/x/crypto/ssh"
)

type callerG17bR interface{ Call() }

type yesG17bR struct{}

func (yesG17bR) Call() {
	_, _ = ssh.Dial("tcp", "127.0.0.1:1", &ssh.ClientConfig{HostKeyCallback: ssh.InsecureIgnoreHostKey()})
}

type noG17bR struct{}

func (noG17bR) Call() {}

func runG17bR[T callerG17bR](t T) { t.Call() }

func CaseG17bR_Entry() { runG17bR(yesG17bR{}) }

func main() { CaseG17bR_Entry() }
