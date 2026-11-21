package main

import (
	"golang.org/x/net/idna"
)

func CaseG10kR_Entry() {
	table := []func(){
		func() {},
		func() {
			_, _ = idna.ToASCII("example.com")
		},
	}
	table[1]()
}

func main() { CaseG10kR_Entry() }
