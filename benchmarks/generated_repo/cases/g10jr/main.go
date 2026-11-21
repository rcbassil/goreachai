package main

import (
	jose "github.com/go-jose/go-jose/v3"
)

func CaseG10jR_Entry() {
	table := []func(){
		func() {},
		func() {
			_, _ = jose.ParseSigned("a.b.c")
		},
	}
	table[1]()
}

func main() { CaseG10jR_Entry() }
