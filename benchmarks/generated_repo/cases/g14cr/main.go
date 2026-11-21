package main

import (
	"golang.org/x/text/unicode/norm"
	"os"
)

func CaseG14cR_Entry() {
	if len(os.Args) > 0 {
		_ = norm.NFC.String("x")
	}
}

func main() { CaseG14cR_Entry() }
