package main

import (
	"github.com/tidwall/gjson"
)

const enabledG01hU = false

func CaseG01hU_Entry() {
	if enabledG01hU {
		_ = gjson.Get("{}", "a")
	}
}

func main() { CaseG01hU_Entry() }
