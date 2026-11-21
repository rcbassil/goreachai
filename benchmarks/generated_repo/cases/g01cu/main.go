package main

import (
	"golang.org/x/text/unicode/norm"
)

const enabledG01cU = false

func CaseG01cU_Entry() {
	if enabledG01cU {
		_ = norm.NFC.String("x")
	}
}

func main() { CaseG01cU_Entry() }
