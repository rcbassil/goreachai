package main

import (
	"github.com/tidwall/gjson"
)

var enabledG11hU bool

func init() { enabledG11hU = false }

func CaseG11hU_Entry() {
	if enabledG11hU {
		_ = gjson.Get("{}", "a")
	}
}

func main() { CaseG11hU_Entry() }
