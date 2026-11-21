package main

import (
	"github.com/microcosm-cc/bluemonday"
)

const enabledG01iU = false

func CaseG01iU_Entry() {
	if enabledG01iU {
		_ = bluemonday.UGCPolicy()
	}
}

func main() { CaseG01iU_Entry() }
