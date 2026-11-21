package main

import (
	"github.com/golang-jwt/jwt/v4"
)

func CaseG06gU_Entry() {
	handlers := map[string]func(){
		"a": func() {
			_, _ = jwt.Parse("a.b.c", nil)
		},
		"b": func() {},
	}
	handlers["b"]()
}

func main() { CaseG06gU_Entry() }
