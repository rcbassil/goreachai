package main

import (
	"github.com/buger/jsonparser"
)

type callerG17fU interface{ Call() }

type yesG17fU struct{}

func (yesG17fU) Call() {
	_ = jsonparser.Delete([]byte(`{"a":1}`), "a")
}

type noG17fU struct{}

func (noG17fU) Call() {}

func runG17fU[T callerG17fU](t T) { t.Call() }

func CaseG17fU_Entry() { runG17fU(noG17fU{}) }

func main() { CaseG17fU_Entry() }
