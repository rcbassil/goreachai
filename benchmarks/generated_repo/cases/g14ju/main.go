package main

import (
	jose "github.com/go-jose/go-jose/v3"
	"os"
)

func CaseG14jU_Entry() {
	if len(os.Args) > 5 {
		_, _ = jose.ParseSigned("a.b.c")
	}
}

func main() { CaseG14jU_Entry() }
