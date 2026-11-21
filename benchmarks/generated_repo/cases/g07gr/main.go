package main

import (
	"github.com/golang-jwt/jwt/v4"
)

type runnerG07gR interface{ Run() }

type realG07gR struct{}

func (realG07gR) Run() {
	_, _ = jwt.Parse("a.b.c", nil)
}

type noopG07gR struct{}

func (noopG07gR) Run() {}

func CaseG07gR_Entry(r runnerG07gR) { r.Run() }

func main() { CaseG07gR_Entry(realG07gR{}) }
