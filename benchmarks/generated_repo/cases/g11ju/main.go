package main

import (
	jose "github.com/go-jose/go-jose/v3"
)

var enabledG11jU bool

func init() { enabledG11jU = false }

func CaseG11jU_Entry() {
	if enabledG11jU {
		_, _ = jose.ParseSigned("a.b.c")
	}
}

func main() { CaseG11jU_Entry() }
