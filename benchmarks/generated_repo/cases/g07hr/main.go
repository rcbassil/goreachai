package main

import (
	"github.com/tidwall/gjson"
)

type runnerG07hR interface{ Run() }

type realG07hR struct{}

func (realG07hR) Run() {
	_ = gjson.Get("{}", "a")
}

type noopG07hR struct{}

func (noopG07hR) Run() {}

func CaseG07hR_Entry(r runnerG07hR) { r.Run() }

func main() { CaseG07hR_Entry(realG07hR{}) }
