package main

import (
	"github.com/microcosm-cc/bluemonday"
	"os"
)

func CaseG14iR_Entry() {
	if len(os.Args) > 0 {
		_ = bluemonday.UGCPolicy()
	}
}

func main() { CaseG14iR_Entry() }
