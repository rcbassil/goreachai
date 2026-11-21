package main

import (
	jose "github.com/go-jose/go-jose/v3"
	"os"
)

func CaseG14jR_Entry() {
	if len(os.Args) > 0 {
		_, _ = jose.ParseSigned("a.b.c")
	}
}

func main() { CaseG14jR_Entry() }
