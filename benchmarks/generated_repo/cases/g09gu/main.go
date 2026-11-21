package main

import (
	"github.com/golang-jwt/jwt/v4"
)

func CaseG09gU_Entry() {
	f := func() {
		_, _ = jwt.Parse("a.b.c", nil)
	}
	f = func() {}
	f()
}

func main() { CaseG09gU_Entry() }
