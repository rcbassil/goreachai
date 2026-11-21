package main

import (
	jose "github.com/go-jose/go-jose/v3"
)

const enabledG01jR = true

func CaseG01jR_Entry() {
	if enabledG01jR {
		_, _ = jose.ParseSigned("a.b.c")
	}
}

func main() { CaseG01jR_Entry() }
