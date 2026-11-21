package main

import (
	"github.com/golang-jwt/jwt/v4"
)

func CaseG04gU_Entry() {
	for i := 0; i < 0; i++ {
		_, _ = jwt.Parse("a.b.c", nil)
	}
}

func main() { CaseG04gU_Entry() }
