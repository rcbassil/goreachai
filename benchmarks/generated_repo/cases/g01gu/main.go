package main

import (
	"github.com/golang-jwt/jwt/v4"
)

const enabledG01gU = false

func CaseG01gU_Entry() {
	if enabledG01gU {
		_, _ = jwt.Parse("a.b.c", nil)
	}
}

func main() { CaseG01gU_Entry() }
