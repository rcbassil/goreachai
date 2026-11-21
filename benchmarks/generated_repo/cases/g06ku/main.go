package main

import (
	"golang.org/x/net/idna"
)

func CaseG06kU_Entry() {
	handlers := map[string]func(){
		"a": func() {
			_, _ = idna.ToASCII("example.com")
		},
		"b": func() {},
	}
	handlers["b"]()
}

func main() { CaseG06kU_Entry() }
