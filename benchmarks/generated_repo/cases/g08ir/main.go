package main

import (
	"github.com/microcosm-cc/bluemonday"
)

const earlyG08iR = false

func CaseG08iR_Entry() {
	if earlyG08iR {
		return
	}
	defer func() {
		_ = recover()
		_ = bluemonday.UGCPolicy()
	}()
	panic("stop")
}

func main() { CaseG08iR_Entry() }
