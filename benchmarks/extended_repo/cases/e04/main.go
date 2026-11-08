package main

import (
	"golang.org/x/text/unicode/norm"
)

func CaseE04_NormPath() {
	x := 5
	if x*x < 0 {
		_ = norm.NFC.String("x")
	}
}

func main() { CaseE04_NormPath() }
