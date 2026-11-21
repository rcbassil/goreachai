package main

import (
	"github.com/golang-jwt/jwt/v4"
)

type runnerG07gU interface{ Run() }

type realG07gU struct{}

func (realG07gU) Run() {
	_, _ = jwt.Parse("a.b.c", nil)
}

type noopG07gU struct{}

func (noopG07gU) Run() {}

func CaseG07gU_Entry(r runnerG07gU) { r.Run() }

func main() { CaseG07gU_Entry(noopG07gU{}) }
