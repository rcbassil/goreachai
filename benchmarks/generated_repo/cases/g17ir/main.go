package main

import (
	"github.com/microcosm-cc/bluemonday"
)

type callerG17iR interface{ Call() }

type yesG17iR struct{}

func (yesG17iR) Call() {
	_ = bluemonday.UGCPolicy()
}

type noG17iR struct{}

func (noG17iR) Call() {}

func runG17iR[T callerG17iR](t T) { t.Call() }

func CaseG17iR_Entry() { runG17iR(yesG17iR{}) }

func main() { CaseG17iR_Entry() }
