package main

import (
	"golang.org/x/text/unicode/norm"
)

func CaseG04cR_Entry() {
	for i := 0; i < 1; i++ {
		_ = norm.NFC.String("x")
	}
}

func main() { CaseG04cR_Entry() }
