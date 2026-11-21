package main

import (
	jose "github.com/go-jose/go-jose/v3"
)

func CaseG13jU_Entry() {
	var v interface{} = 42
	if _, ok := v.(string); ok {
		_, _ = jose.ParseSigned("a.b.c")
	}
}

func main() { CaseG13jU_Entry() }
