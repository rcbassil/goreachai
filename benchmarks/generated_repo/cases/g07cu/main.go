package main

import (
	"golang.org/x/text/unicode/norm"
)

type runnerG07cU interface{ Run() }

type realG07cU struct{}

func (realG07cU) Run() {
	_ = norm.NFC.String("x")
}

type noopG07cU struct{}

func (noopG07cU) Run() {}

func CaseG07cU_Entry(r runnerG07cU) { r.Run() }

func main() { CaseG07cU_Entry(noopG07cU{}) }
