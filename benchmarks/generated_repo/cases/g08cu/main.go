package main

import (
	"golang.org/x/text/unicode/norm"
)

const earlyG08cU = true

func CaseG08cU_Entry() {
	if earlyG08cU {
		return
	}
	defer func() {
		_ = recover()
		_ = norm.NFC.String("x")
	}()
	panic("stop")
}

func main() { CaseG08cU_Entry() }
