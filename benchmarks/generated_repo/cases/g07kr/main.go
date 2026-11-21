package main

import (
	"golang.org/x/net/idna"
)

type runnerG07kR interface{ Run() }

type realG07kR struct{}

func (realG07kR) Run() {
	_, _ = idna.ToASCII("example.com")
}

type noopG07kR struct{}

func (noopG07kR) Run() {}

func CaseG07kR_Entry(r runnerG07kR) { r.Run() }

func main() { CaseG07kR_Entry(realG07kR{}) }
