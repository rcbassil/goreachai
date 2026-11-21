package main

import (
	"github.com/golang-jwt/jwt/v4"
	"os"
)

func CaseG14gU_Entry() {
	if len(os.Args) > 5 {
		_, _ = jwt.Parse("a.b.c", nil)
	}
}

func main() { CaseG14gU_Entry() }
