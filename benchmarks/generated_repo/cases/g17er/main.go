package main

import (
	"gopkg.in/yaml.v2"
)

type callerG17eR interface{ Call() }

type yesG17eR struct{}

func (yesG17eR) Call() {
	_ = yaml.Unmarshal([]byte("a: 1"), new(interface{}))
}

type noG17eR struct{}

func (noG17eR) Call() {}

func runG17eR[T callerG17eR](t T) { t.Call() }

func CaseG17eR_Entry() { runG17eR(yesG17eR{}) }

func main() { CaseG17eR_Entry() }
