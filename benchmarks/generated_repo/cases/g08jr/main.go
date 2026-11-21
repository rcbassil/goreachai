package main

import (
	jose "github.com/go-jose/go-jose/v3"
)

const earlyG08jR = false

func CaseG08jR_Entry() {
	if earlyG08jR {
		return
	}
	defer func() {
		_ = recover()
		_, _ = jose.ParseSigned("a.b.c")
	}()
	panic("stop")
}

func main() { CaseG08jR_Entry() }
