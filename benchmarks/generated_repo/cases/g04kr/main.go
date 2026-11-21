package main

import (
	"golang.org/x/net/idna"
)

func CaseG04kR_Entry() {
	for i := 0; i < 1; i++ {
		_, _ = idna.ToASCII("example.com")
	}
}

func main() { CaseG04kR_Entry() }
