package main

import (
	"github.com/microcosm-cc/bluemonday"
)

type runnerG07iR interface{ Run() }

type realG07iR struct{}

func (realG07iR) Run() {
	_ = bluemonday.UGCPolicy()
}

type noopG07iR struct{}

func (noopG07iR) Run() {}

func CaseG07iR_Entry(r runnerG07iR) { r.Run() }

func main() { CaseG07iR_Entry(realG07iR{}) }
