package main

import (
	"golang.org/x/text/unicode/norm"
)

func CaseG05cU_Entry() {
	x := 5
	if x*x < 0 {
		_ = norm.NFC.String("x")
	}
}

func main() { CaseG05cU_Entry() }
