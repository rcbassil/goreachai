package main

import (
	"github.com/golang-jwt/jwt/v4"
)

type callerG17gU interface{ Call() }

type yesG17gU struct{}

func (yesG17gU) Call() {
	_, _ = jwt.Parse("a.b.c", nil)
}

type noG17gU struct{}

func (noG17gU) Call() {}

func runG17gU[T callerG17gU](t T) { t.Call() }

func CaseG17gU_Entry() { runG17gU(noG17gU{}) }

func main() { CaseG17gU_Entry() }
