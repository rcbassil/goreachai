package main

import (
	jose "github.com/go-jose/go-jose/v3"
)

type callerG17jU interface{ Call() }

type yesG17jU struct{}

func (yesG17jU) Call() {
	_, _ = jose.ParseSigned("a.b.c")
}

type noG17jU struct{}

func (noG17jU) Call() {}

func runG17jU[T callerG17jU](t T) { t.Call() }

func CaseG17jU_Entry() { runG17jU(noG17jU{}) }

func main() { CaseG17jU_Entry() }
