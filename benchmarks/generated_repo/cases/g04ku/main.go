package main

import (
	"golang.org/x/net/idna"
)

func CaseG04kU_Entry() {
	for i := 0; i < 0; i++ {
		_, _ = idna.ToASCII("example.com")
	}
}

func main() { CaseG04kU_Entry() }
