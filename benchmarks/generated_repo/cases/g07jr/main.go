package main

import (
	jose "github.com/go-jose/go-jose/v3"
)

type runnerG07jR interface{ Run() }

type realG07jR struct{}

func (realG07jR) Run() {
	_, _ = jose.ParseSigned("a.b.c")
}

type noopG07jR struct{}

func (noopG07jR) Run() {}

func CaseG07jR_Entry(r runnerG07jR) { r.Run() }

func main() { CaseG07jR_Entry(realG07jR{}) }
