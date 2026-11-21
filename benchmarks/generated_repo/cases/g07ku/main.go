package main

import (
	"golang.org/x/net/idna"
)

type runnerG07kU interface{ Run() }

type realG07kU struct{}

func (realG07kU) Run() {
	_, _ = idna.ToASCII("example.com")
}

type noopG07kU struct{}

func (noopG07kU) Run() {}

func CaseG07kU_Entry(r runnerG07kU) { r.Run() }

func main() { CaseG07kU_Entry(noopG07kU{}) }
