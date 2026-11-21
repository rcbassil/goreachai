package main

import (
	"github.com/golang-jwt/jwt/v4"
	"os"
)

func CaseG14gR_Entry() {
	if len(os.Args) > 0 {
		_, _ = jwt.Parse("a.b.c", nil)
	}
}

func main() { CaseG14gR_Entry() }
