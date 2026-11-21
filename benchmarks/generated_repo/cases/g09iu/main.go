package main

import (
	"github.com/microcosm-cc/bluemonday"
)

func CaseG09iU_Entry() {
	f := func() {
		_ = bluemonday.UGCPolicy()
	}
	f = func() {}
	f()
}

func main() { CaseG09iU_Entry() }
