package main

import (
	"golang.org/x/text/unicode/norm"
)

func CaseE23_NormPath() {
	for i := 10; i < 5; i++ {
		_ = norm.NFC.String("x")
	}
}

func main() { CaseE23_NormPath() }
