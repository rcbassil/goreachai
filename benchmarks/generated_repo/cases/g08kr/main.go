package main

import (
	"golang.org/x/net/idna"
)

const earlyG08kR = false

func CaseG08kR_Entry() {
	if earlyG08kR {
		return
	}
	defer func() {
		_ = recover()
		_, _ = idna.ToASCII("example.com")
	}()
	panic("stop")
}

func main() { CaseG08kR_Entry() }
