package main

import (
	jose "github.com/go-jose/go-jose/v3"
)

func CaseG06jU_Entry() {
	handlers := map[string]func(){
		"a": func() {
			_, _ = jose.ParseSigned("a.b.c")
		},
		"b": func() {},
	}
	handlers["b"]()
}

func main() { CaseG06jU_Entry() }
