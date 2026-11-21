package main

import (
	jose "github.com/go-jose/go-jose/v3"
)

type callerG17jR interface{ Call() }

type yesG17jR struct{}

func (yesG17jR) Call() {
	_, _ = jose.ParseSigned("a.b.c")
}

type noG17jR struct{}

func (noG17jR) Call() {}

func runG17jR[T callerG17jR](t T) { t.Call() }

func CaseG17jR_Entry() { runG17jR(yesG17jR{}) }

func main() { CaseG17jR_Entry() }
