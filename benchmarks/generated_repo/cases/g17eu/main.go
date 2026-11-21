package main

import (
	"gopkg.in/yaml.v2"
)

type callerG17eU interface{ Call() }

type yesG17eU struct{}

func (yesG17eU) Call() {
	_ = yaml.Unmarshal([]byte("a: 1"), new(interface{}))
}

type noG17eU struct{}

func (noG17eU) Call() {}

func runG17eU[T callerG17eU](t T) { t.Call() }

func CaseG17eU_Entry() { runG17eU(noG17eU{}) }

func main() { CaseG17eU_Entry() }
