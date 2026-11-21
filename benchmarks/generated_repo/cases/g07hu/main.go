package main

import (
	"github.com/tidwall/gjson"
)

type runnerG07hU interface{ Run() }

type realG07hU struct{}

func (realG07hU) Run() {
	_ = gjson.Get("{}", "a")
}

type noopG07hU struct{}

func (noopG07hU) Run() {}

func CaseG07hU_Entry(r runnerG07hU) { r.Run() }

func main() { CaseG07hU_Entry(noopG07hU{}) }
