package main

import (
	"github.com/tidwall/gjson"
)

func CaseG05hU_Entry() {
	x := 5
	if x*x < 0 {
		_ = gjson.Get("{}", "a")
	}
}

func main() { CaseG05hU_Entry() }
