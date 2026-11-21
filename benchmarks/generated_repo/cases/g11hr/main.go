package main

import (
	"github.com/tidwall/gjson"
)

var enabledG11hR bool

func init() { enabledG11hR = true }

func CaseG11hR_Entry() {
	if enabledG11hR {
		_ = gjson.Get("{}", "a")
	}
}

func main() { CaseG11hR_Entry() }
