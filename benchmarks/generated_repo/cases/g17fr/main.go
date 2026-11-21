package main

import (
	"github.com/buger/jsonparser"
)

type callerG17fR interface{ Call() }

type yesG17fR struct{}

func (yesG17fR) Call() {
	_ = jsonparser.Delete([]byte(`{"a":1}`), "a")
}

type noG17fR struct{}

func (noG17fR) Call() {}

func runG17fR[T callerG17fR](t T) { t.Call() }

func CaseG17fR_Entry() { runG17fR(yesG17fR{}) }

func main() { CaseG17fR_Entry() }
