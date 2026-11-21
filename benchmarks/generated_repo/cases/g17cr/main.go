package main

import (
	"golang.org/x/text/unicode/norm"
)

type callerG17cR interface{ Call() }

type yesG17cR struct{}

func (yesG17cR) Call() {
	_ = norm.NFC.String("x")
}

type noG17cR struct{}

func (noG17cR) Call() {}

func runG17cR[T callerG17cR](t T) { t.Call() }

func CaseG17cR_Entry() { runG17cR(yesG17cR{}) }

func main() { CaseG17cR_Entry() }
