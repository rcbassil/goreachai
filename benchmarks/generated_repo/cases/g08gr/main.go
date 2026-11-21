package main

import (
	"github.com/golang-jwt/jwt/v4"
)

const earlyG08gR = false

func CaseG08gR_Entry() {
	if earlyG08gR {
		return
	}
	defer func() {
		_ = recover()
		_, _ = jwt.Parse("a.b.c", nil)
	}()
	panic("stop")
}

func main() { CaseG08gR_Entry() }
