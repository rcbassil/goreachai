package main

import (
	"github.com/tidwall/gjson"
)

const enabledG01hR = true

func CaseG01hR_Entry() {
	if enabledG01hR {
		_ = gjson.Get("{}", "a")
	}
}

func main() { CaseG01hR_Entry() }
