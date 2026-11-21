package main

import (
	"github.com/golang-jwt/jwt/v4"
)

const earlyG08gU = true

func CaseG08gU_Entry() {
	if earlyG08gU {
		return
	}
	defer func() {
		_ = recover()
		_, _ = jwt.Parse("a.b.c", nil)
	}()
	panic("stop")
}

func main() { CaseG08gU_Entry() }
