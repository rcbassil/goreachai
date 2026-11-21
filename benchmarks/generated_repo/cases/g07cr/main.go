package main

import (
	"golang.org/x/text/unicode/norm"
)

type runnerG07cR interface{ Run() }

type realG07cR struct{}

func (realG07cR) Run() {
	_ = norm.NFC.String("x")
}

type noopG07cR struct{}

func (noopG07cR) Run() {}

func CaseG07cR_Entry(r runnerG07cR) { r.Run() }

func main() { CaseG07cR_Entry(realG07cR{}) }
