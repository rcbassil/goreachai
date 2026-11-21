package main

import (
	"golang.org/x/net/idna"
)

func CaseG05kU_Entry() {
	x := 5
	if x*x < 0 {
		_, _ = idna.ToASCII("example.com")
	}
}

func main() { CaseG05kU_Entry() }
