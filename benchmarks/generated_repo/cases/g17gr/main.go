package main

import (
	"github.com/golang-jwt/jwt/v4"
)

type callerG17gR interface{ Call() }

type yesG17gR struct{}

func (yesG17gR) Call() {
	_, _ = jwt.Parse("a.b.c", nil)
}

type noG17gR struct{}

func (noG17gR) Call() {}

func runG17gR[T callerG17gR](t T) { t.Call() }

func CaseG17gR_Entry() { runG17gR(yesG17gR{}) }

func main() { CaseG17gR_Entry() }
