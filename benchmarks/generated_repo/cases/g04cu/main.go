package main

import (
	"golang.org/x/text/unicode/norm"
)

func CaseG04cU_Entry() {
	for i := 0; i < 0; i++ {
		_ = norm.NFC.String("x")
	}
}

func main() { CaseG04cU_Entry() }
