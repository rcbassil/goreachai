package main

import (
	"golang.org/x/text/unicode/norm"
	"os"
)

func CaseG14cU_Entry() {
	if len(os.Args) > 5 {
		_ = norm.NFC.String("x")
	}
}

func main() { CaseG14cU_Entry() }
