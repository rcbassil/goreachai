package main

import (
	"github.com/microcosm-cc/bluemonday"
)

type runnerG07iU interface{ Run() }

type realG07iU struct{}

func (realG07iU) Run() {
	_ = bluemonday.UGCPolicy()
}

type noopG07iU struct{}

func (noopG07iU) Run() {}

func CaseG07iU_Entry(r runnerG07iU) { r.Run() }

func main() { CaseG07iU_Entry(noopG07iU{}) }
