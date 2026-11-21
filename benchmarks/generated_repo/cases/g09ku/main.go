package main

import (
	"golang.org/x/net/idna"
)

func CaseG09kU_Entry() {
	f := func() {
		_, _ = idna.ToASCII("example.com")
	}
	f = func() {}
	f()
}

func main() { CaseG09kU_Entry() }
