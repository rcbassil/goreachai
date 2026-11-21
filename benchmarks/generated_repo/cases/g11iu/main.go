package main

import (
	"github.com/microcosm-cc/bluemonday"
)

var enabledG11iU bool

func init() { enabledG11iU = false }

func CaseG11iU_Entry() {
	if enabledG11iU {
		_ = bluemonday.UGCPolicy()
	}
}

func main() { CaseG11iU_Entry() }
