package main

import (
	"github.com/golang-jwt/jwt/v4"
)

func CaseG06gR_Entry() {
	handlers := map[string]func(){
		"a": func() {
			_, _ = jwt.Parse("a.b.c", nil)
		},
		"b": func() {},
	}
	handlers["a"]()
}

func main() { CaseG06gR_Entry() }
