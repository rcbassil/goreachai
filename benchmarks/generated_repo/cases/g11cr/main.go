package main

import (
	"golang.org/x/text/unicode/norm"
)

var enabledG11cR bool

func init() { enabledG11cR = true }

func CaseG11cR_Entry() {
	if enabledG11cR {
		_ = norm.NFC.String("x")
	}
}

func main() { CaseG11cR_Entry() }
