package main

import (
	"golang.org/x/net/idna"
)

const enabledG01kU = false

func CaseG01kU_Entry() {
	if enabledG01kU {
		_, _ = idna.ToASCII("example.com")
	}
}

func main() { CaseG01kU_Entry() }
