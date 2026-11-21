package main

import (
	jose "github.com/go-jose/go-jose/v3"
)

func CaseG06jR_Entry() {
	handlers := map[string]func(){
		"a": func() {
			_, _ = jose.ParseSigned("a.b.c")
		},
		"b": func() {},
	}
	handlers["a"]()
}

func main() { CaseG06jR_Entry() }
