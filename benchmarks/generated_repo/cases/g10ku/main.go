package main

import (
	"golang.org/x/net/idna"
)

func CaseG10kU_Entry() {
	table := []func(){
		func() {},
		func() {
			_, _ = idna.ToASCII("example.com")
		},
	}
	table[0]()
}

func main() { CaseG10kU_Entry() }
