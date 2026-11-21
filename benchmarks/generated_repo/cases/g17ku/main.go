package main

import (
	"golang.org/x/net/idna"
)

type callerG17kU interface{ Call() }

type yesG17kU struct{}

func (yesG17kU) Call() {
	_, _ = idna.ToASCII("example.com")
}

type noG17kU struct{}

func (noG17kU) Call() {}

func runG17kU[T callerG17kU](t T) { t.Call() }

func CaseG17kU_Entry() { runG17kU(noG17kU{}) }

func main() { CaseG17kU_Entry() }
