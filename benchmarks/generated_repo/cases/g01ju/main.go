package main

import (
	jose "github.com/go-jose/go-jose/v3"
)

const enabledG01jU = false

func CaseG01jU_Entry() {
	if enabledG01jU {
		_, _ = jose.ParseSigned("a.b.c")
	}
}

func main() { CaseG01jU_Entry() }
