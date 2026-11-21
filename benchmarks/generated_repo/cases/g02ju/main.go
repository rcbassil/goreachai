package main

import (
	jose "github.com/go-jose/go-jose/v3"
)

func CaseG02jU_Entry(mode string) {
	if mode == "skip" {
		return
	}
	_, _ = jose.ParseSigned("a.b.c")
}

func main() { CaseG02jU_Entry("skip") }
