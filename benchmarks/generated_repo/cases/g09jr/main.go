package main

import (
	jose "github.com/go-jose/go-jose/v3"
)

func CaseG09jR_Entry() {
	f := func() {
		_, _ = jose.ParseSigned("a.b.c")
	}
	// f is called as it was defined
	f()
}

func main() { CaseG09jR_Entry() }
