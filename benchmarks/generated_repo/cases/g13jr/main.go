package main

import (
	jose "github.com/go-jose/go-jose/v3"
)

func CaseG13jR_Entry() {
	var v interface{} = "x"
	if _, ok := v.(string); ok {
		_, _ = jose.ParseSigned("a.b.c")
	}
}

func main() { CaseG13jR_Entry() }
