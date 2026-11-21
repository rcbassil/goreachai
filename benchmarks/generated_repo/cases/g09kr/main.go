package main

import (
	"golang.org/x/net/idna"
)

func CaseG09kR_Entry() {
	f := func() {
		_, _ = idna.ToASCII("example.com")
	}
	// f is called as it was defined
	f()
}

func main() { CaseG09kR_Entry() }
