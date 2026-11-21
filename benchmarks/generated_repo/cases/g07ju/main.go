package main

import (
	jose "github.com/go-jose/go-jose/v3"
)

type runnerG07jU interface{ Run() }

type realG07jU struct{}

func (realG07jU) Run() {
	_, _ = jose.ParseSigned("a.b.c")
}

type noopG07jU struct{}

func (noopG07jU) Run() {}

func CaseG07jU_Entry(r runnerG07jU) { r.Run() }

func main() { CaseG07jU_Entry(noopG07jU{}) }
