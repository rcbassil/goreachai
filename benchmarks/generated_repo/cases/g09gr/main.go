package main

import (
	"github.com/golang-jwt/jwt/v4"
)

func CaseG09gR_Entry() {
	f := func() {
		_, _ = jwt.Parse("a.b.c", nil)
	}
	// f is called as it was defined
	f()
}

func main() { CaseG09gR_Entry() }
