package main

import (
	"github.com/tidwall/gjson"
)

func CaseG02hU_Entry(mode string) {
	if mode == "skip" {
		return
	}
	_ = gjson.Get("{}", "a")
}

func main() { CaseG02hU_Entry("skip") }
