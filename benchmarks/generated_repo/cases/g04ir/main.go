package main

import (
	"github.com/microcosm-cc/bluemonday"
)

func CaseG04iR_Entry() {
	for i := 0; i < 1; i++ {
		_ = bluemonday.UGCPolicy()
	}
}

func main() { CaseG04iR_Entry() }
