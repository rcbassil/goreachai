package main

import (
	"golang.org/x/net/idna"
)

func CaseG02kR_Entry(mode string) {
	if mode == "skip" {
		return
	}
	_, _ = idna.ToASCII("example.com")
}

func main() { CaseG02kR_Entry("run") }
