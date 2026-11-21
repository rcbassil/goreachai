package main

import (
	"github.com/microcosm-cc/bluemonday"
)

func CaseG05iR_Entry() {
	x := 5
	if x*x > 0 {
		_ = bluemonday.UGCPolicy()
	}
}

func main() { CaseG05iR_Entry() }
