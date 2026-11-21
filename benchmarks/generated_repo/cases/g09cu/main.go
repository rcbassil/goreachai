package main

import (
	"golang.org/x/text/unicode/norm"
)

func CaseG09cU_Entry() {
	f := func() {
		_ = norm.NFC.String("x")
	}
	f = func() {}
	f()
}

func main() { CaseG09cU_Entry() }
