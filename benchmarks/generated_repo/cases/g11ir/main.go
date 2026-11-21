package main

import (
	"github.com/microcosm-cc/bluemonday"
)

var enabledG11iR bool

func init() { enabledG11iR = true }

func CaseG11iR_Entry() {
	if enabledG11iR {
		_ = bluemonday.UGCPolicy()
	}
}

func main() { CaseG11iR_Entry() }
