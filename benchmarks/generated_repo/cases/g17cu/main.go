package main

import (
	"golang.org/x/text/unicode/norm"
)

type callerG17cU interface{ Call() }

type yesG17cU struct{}

func (yesG17cU) Call() {
	_ = norm.NFC.String("x")
}

type noG17cU struct{}

func (noG17cU) Call() {}

func runG17cU[T callerG17cU](t T) { t.Call() }

func CaseG17cU_Entry() { runG17cU(noG17cU{}) }

func main() { CaseG17cU_Entry() }
