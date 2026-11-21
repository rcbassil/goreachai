package main

import (
	"github.com/tidwall/gjson"
)

type callerG17hU interface{ Call() }

type yesG17hU struct{}

func (yesG17hU) Call() {
	_ = gjson.Get("{}", "a")
}

type noG17hU struct{}

func (noG17hU) Call() {}

func runG17hU[T callerG17hU](t T) { t.Call() }

func CaseG17hU_Entry() { runG17hU(noG17hU{}) }

func main() { CaseG17hU_Entry() }
