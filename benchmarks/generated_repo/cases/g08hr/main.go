package main

import (
	"github.com/tidwall/gjson"
)

const earlyG08hR = false

func CaseG08hR_Entry() {
	if earlyG08hR {
		return
	}
	defer func() {
		_ = recover()
		_ = gjson.Get("{}", "a")
	}()
	panic("stop")
}

func main() { CaseG08hR_Entry() }
