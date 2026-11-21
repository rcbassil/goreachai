package main

import (
	"github.com/microcosm-cc/bluemonday"
)

func CaseG02iU_Entry(mode string) {
	if mode == "skip" {
		return
	}
	_ = bluemonday.UGCPolicy()
}

func main() { CaseG02iU_Entry("skip") }
