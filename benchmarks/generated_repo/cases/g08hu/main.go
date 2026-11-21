package main

import (
	"github.com/tidwall/gjson"
)

const earlyG08hU = true

func CaseG08hU_Entry() {
	if earlyG08hU {
		return
	}
	defer func() {
		_ = recover()
		_ = gjson.Get("{}", "a")
	}()
	panic("stop")
}

func main() { CaseG08hU_Entry() }
