package main

import (
	"golang.org/x/text/unicode/norm"
)

func CaseG09cR_Entry() {
	f := func() {
		_ = norm.NFC.String("x")
	}
	// f is called as it was defined
	f()
}

func main() { CaseG09cR_Entry() }
