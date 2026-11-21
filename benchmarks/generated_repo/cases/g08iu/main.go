package main

import (
	"github.com/microcosm-cc/bluemonday"
)

const earlyG08iU = true

func CaseG08iU_Entry() {
	if earlyG08iU {
		return
	}
	defer func() {
		_ = recover()
		_ = bluemonday.UGCPolicy()
	}()
	panic("stop")
}

func main() { CaseG08iU_Entry() }
