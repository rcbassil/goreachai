package main

import (
	"golang.org/x/text/unicode/norm"
)

func CaseG06cR_Entry() {
	handlers := map[string]func(){
		"a": func() {
			_ = norm.NFC.String("x")
		},
		"b": func() {},
	}
	handlers["a"]()
}

func main() { CaseG06cR_Entry() }
