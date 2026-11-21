package main

import (
	"golang.org/x/text/unicode/norm"
)

const earlyG08cR = false

func CaseG08cR_Entry() {
	if earlyG08cR {
		return
	}
	defer func() {
		_ = recover()
		_ = norm.NFC.String("x")
	}()
	panic("stop")
}

func main() { CaseG08cR_Entry() }
