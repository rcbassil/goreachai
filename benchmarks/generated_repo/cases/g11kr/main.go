package main

import (
	"golang.org/x/net/idna"
)

var enabledG11kR bool

func init() { enabledG11kR = true }

func CaseG11kR_Entry() {
	if enabledG11kR {
		_, _ = idna.ToASCII("example.com")
	}
}

func main() { CaseG11kR_Entry() }
