package main

import (
	"github.com/golang-jwt/jwt/v4"
)

func CaseG04gR_Entry() {
	for i := 0; i < 1; i++ {
		_, _ = jwt.Parse("a.b.c", nil)
	}
}

func main() { CaseG04gR_Entry() }
