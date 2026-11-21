package main

import (
	"golang.org/x/net/idna"
)

func CaseG05kR_Entry() {
	x := 5
	if x*x > 0 {
		_, _ = idna.ToASCII("example.com")
	}
}

func main() { CaseG05kR_Entry() }
