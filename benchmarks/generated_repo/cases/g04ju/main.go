package main

import (
	jose "github.com/go-jose/go-jose/v3"
)

func CaseG04jU_Entry() {
	for i := 0; i < 0; i++ {
		_, _ = jose.ParseSigned("a.b.c")
	}
}

func main() { CaseG04jU_Entry() }
