package main

import (
	"github.com/tidwall/gjson"
)

type callerG17hR interface{ Call() }

type yesG17hR struct{}

func (yesG17hR) Call() {
	_ = gjson.Get("{}", "a")
}

type noG17hR struct{}

func (noG17hR) Call() {}

func runG17hR[T callerG17hR](t T) { t.Call() }

func CaseG17hR_Entry() { runG17hR(yesG17hR{}) }

func main() { CaseG17hR_Entry() }
