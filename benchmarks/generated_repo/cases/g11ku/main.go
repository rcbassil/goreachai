package main

import (
	"golang.org/x/net/idna"
)

var enabledG11kU bool

func init() { enabledG11kU = false }

func CaseG11kU_Entry() {
	if enabledG11kU {
		_, _ = idna.ToASCII("example.com")
	}
}

func main() { CaseG11kU_Entry() }
