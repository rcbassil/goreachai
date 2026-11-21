package main

import (
	"golang.org/x/text/unicode/norm"
)

const enabledG01cR = true

func CaseG01cR_Entry() {
	if enabledG01cR {
		_ = norm.NFC.String("x")
	}
}

func main() { CaseG01cR_Entry() }
