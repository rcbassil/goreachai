package main

import (
	"golang.org/x/text/unicode/norm"
)

const debugLevel = 1

func CaseE15_NormPath() {
	if debugLevel > 3 {
		_ = norm.NFC.String("x")
	}
}

func main() { CaseE15_NormPath() }
