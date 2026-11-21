package main

import (
	"golang.org/x/net/idna"
)

func CaseG13kR_Entry() {
	var v interface{} = "x"
	if _, ok := v.(string); ok {
		_, _ = idna.ToASCII("example.com")
	}
}

func main() { CaseG13kR_Entry() }
