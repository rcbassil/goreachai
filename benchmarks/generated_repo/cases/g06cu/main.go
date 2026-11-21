package main

import (
	"golang.org/x/text/unicode/norm"
)

func CaseG06cU_Entry() {
	handlers := map[string]func(){
		"a": func() {
			_ = norm.NFC.String("x")
		},
		"b": func() {},
	}
	handlers["b"]()
}

func main() { CaseG06cU_Entry() }
