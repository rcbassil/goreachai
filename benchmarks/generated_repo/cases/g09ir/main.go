package main

import (
	"github.com/microcosm-cc/bluemonday"
)

func CaseG09iR_Entry() {
	f := func() {
		_ = bluemonday.UGCPolicy()
	}
	// f is called as it was defined
	f()
}

func main() { CaseG09iR_Entry() }
