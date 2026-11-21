package main

import (
	jose "github.com/go-jose/go-jose/v3"
)

func CaseG10jU_Entry() {
	table := []func(){
		func() {},
		func() {
			_, _ = jose.ParseSigned("a.b.c")
		},
	}
	table[0]()
}

func main() { CaseG10jU_Entry() }
