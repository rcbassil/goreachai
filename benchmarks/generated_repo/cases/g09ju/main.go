package main

import (
	jose "github.com/go-jose/go-jose/v3"
)

func CaseG09jU_Entry() {
	f := func() {
		_, _ = jose.ParseSigned("a.b.c")
	}
	f = func() {}
	f()
}

func main() { CaseG09jU_Entry() }
