package main

import (
	"golang.org/x/text/unicode/norm"
)

var enabledG11cU bool

func init() { enabledG11cU = false }

func CaseG11cU_Entry() {
	if enabledG11cU {
		_ = norm.NFC.String("x")
	}
}

func main() { CaseG11cU_Entry() }
