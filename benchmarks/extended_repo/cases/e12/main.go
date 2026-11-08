package main

import (
	"golang.org/x/text/unicode/norm"
	"os"
)

func CaseE12_NormPath() {
	if len(os.Args) >= 1 {
		_ = norm.NFC.String("x")
	}
}

func main() { CaseE12_NormPath() }
