package main

import (
	"golang.org/x/net/idna"
)

const earlyG08kU = true

func CaseG08kU_Entry() {
	if earlyG08kU {
		return
	}
	defer func() {
		_ = recover()
		_, _ = idna.ToASCII("example.com")
	}()
	panic("stop")
}

func main() { CaseG08kU_Entry() }
