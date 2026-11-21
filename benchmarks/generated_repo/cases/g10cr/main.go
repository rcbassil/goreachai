package main

import (
	"golang.org/x/text/unicode/norm"
)

func CaseG10cR_Entry() {
	table := []func(){
		func() {},
		func() {
			_ = norm.NFC.String("x")
		},
	}
	table[1]()
}

func main() { CaseG10cR_Entry() }
