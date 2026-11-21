package main

import (
	jose "github.com/go-jose/go-jose/v3"
)

const earlyG08jU = true

func CaseG08jU_Entry() {
	if earlyG08jU {
		return
	}
	defer func() {
		_ = recover()
		_, _ = jose.ParseSigned("a.b.c")
	}()
	panic("stop")
}

func main() { CaseG08jU_Entry() }
