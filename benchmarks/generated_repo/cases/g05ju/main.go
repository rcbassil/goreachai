package main

import (
	jose "github.com/go-jose/go-jose/v3"
)

func CaseG05jU_Entry() {
	x := 5
	if x*x < 0 {
		_, _ = jose.ParseSigned("a.b.c")
	}
}

func main() { CaseG05jU_Entry() }
