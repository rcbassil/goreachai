package main

import (
	"golang.org/x/net/idna"
)

type callerG17kR interface{ Call() }

type yesG17kR struct{}

func (yesG17kR) Call() {
	_, _ = idna.ToASCII("example.com")
}

type noG17kR struct{}

func (noG17kR) Call() {}

func runG17kR[T callerG17kR](t T) { t.Call() }

func CaseG17kR_Entry() { runG17kR(yesG17kR{}) }

func main() { CaseG17kR_Entry() }
