package main

import (
	"github.com/microcosm-cc/bluemonday"
)

const enabledG01iR = true

func CaseG01iR_Entry() {
	if enabledG01iR {
		_ = bluemonday.UGCPolicy()
	}
}

func main() { CaseG01iR_Entry() }
