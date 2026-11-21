package main

import (
	"github.com/golang-jwt/jwt/v4"
)

func CaseG05gU_Entry() {
	x := 5
	if x*x < 0 {
		_, _ = jwt.Parse("a.b.c", nil)
	}
}

func main() { CaseG05gU_Entry() }
