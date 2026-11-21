package main

import (
	"golang.org/x/net/idna"
)

func CaseG06kR_Entry() {
	handlers := map[string]func(){
		"a": func() {
			_, _ = idna.ToASCII("example.com")
		},
		"b": func() {},
	}
	handlers["a"]()
}

func main() { CaseG06kR_Entry() }
