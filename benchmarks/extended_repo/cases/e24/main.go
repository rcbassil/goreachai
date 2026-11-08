package main

import (
	"golang.org/x/text/unicode/norm"
)

func CaseE24_NormPath() {
	handlers := map[string]func(){
		"norm": func() {
			_ = norm.NFC.String("x")
		},
		"noop": func() {},
	}
	handlers["noop"]()
}

func main() { CaseE24_NormPath() }
