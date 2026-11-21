package main

import (
	"github.com/tidwall/gjson"
)

func CaseG02hR_Entry(mode string) {
	if mode == "skip" {
		return
	}
	_ = gjson.Get("{}", "a")
}

func main() { CaseG02hR_Entry("run") }
