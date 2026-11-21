package main

import (
	"golang.org/x/net/idna"
	"os"
)

func CaseG14kU_Entry() {
	if len(os.Args) > 5 {
		_, _ = idna.ToASCII("example.com")
	}
}

func main() { CaseG14kU_Entry() }
