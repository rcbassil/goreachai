package main

import (
	"golang.org/x/net/idna"
)

func CaseG13kU_Entry() {
	var v interface{} = 42
	if _, ok := v.(string); ok {
		_, _ = idna.ToASCII("example.com")
	}
}

func main() { CaseG13kU_Entry() }
