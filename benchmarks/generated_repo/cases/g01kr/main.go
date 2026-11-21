package main

import (
	"golang.org/x/net/idna"
)

const enabledG01kR = true

func CaseG01kR_Entry() {
	if enabledG01kR {
		_, _ = idna.ToASCII("example.com")
	}
}

func main() { CaseG01kR_Entry() }
