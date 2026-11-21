package main

import (
	"golang.org/x/net/idna"
	"os"
)

func CaseG14kR_Entry() {
	if len(os.Args) > 0 {
		_, _ = idna.ToASCII("example.com")
	}
}

func main() { CaseG14kR_Entry() }
