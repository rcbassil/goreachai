package main

import (
	"github.com/microcosm-cc/bluemonday"
	"os"
)

func CaseG14iU_Entry() {
	if len(os.Args) > 5 {
		_ = bluemonday.UGCPolicy()
	}
}

func main() { CaseG14iU_Entry() }
