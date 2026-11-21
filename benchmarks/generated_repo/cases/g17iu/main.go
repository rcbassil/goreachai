package main

import (
	"github.com/microcosm-cc/bluemonday"
)

type callerG17iU interface{ Call() }

type yesG17iU struct{}

func (yesG17iU) Call() {
	_ = bluemonday.UGCPolicy()
}

type noG17iU struct{}

func (noG17iU) Call() {}

func runG17iU[T callerG17iU](t T) { t.Call() }

func CaseG17iU_Entry() { runG17iU(noG17iU{}) }

func main() { CaseG17iU_Entry() }
