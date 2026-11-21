package main

import (
	"golang.org/x/text/unicode/norm"
)

func CaseG02cR_Entry(mode string) {
	if mode == "skip" {
		return
	}
	_ = norm.NFC.String("x")
}

func main() { CaseG02cR_Entry("run") }
