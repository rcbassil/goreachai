package main

import (
	"golang.org/x/net/idna"
)

func CaseG02kU_Entry(mode string) {
	if mode == "skip" {
		return
	}
	_, _ = idna.ToASCII("example.com")
}

func main() { CaseG02kU_Entry("skip") }
