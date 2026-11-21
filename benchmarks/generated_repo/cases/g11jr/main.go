package main

import (
	jose "github.com/go-jose/go-jose/v3"
)

var enabledG11jR bool

func init() { enabledG11jR = true }

func CaseG11jR_Entry() {
	if enabledG11jR {
		_, _ = jose.ParseSigned("a.b.c")
	}
}

func main() { CaseG11jR_Entry() }
