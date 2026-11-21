package main

import (
	"github.com/golang-jwt/jwt/v4"
)

const enabledG01gR = true

func CaseG01gR_Entry() {
	if enabledG01gR {
		_, _ = jwt.Parse("a.b.c", nil)
	}
}

func main() { CaseG01gR_Entry() }
