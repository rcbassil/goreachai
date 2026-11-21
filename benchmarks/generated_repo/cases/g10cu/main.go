package main

import (
	"golang.org/x/text/unicode/norm"
)

func CaseG10cU_Entry() {
	table := []func(){
		func() {},
		func() {
			_ = norm.NFC.String("x")
		},
	}
	table[0]()
}

func main() { CaseG10cU_Entry() }
