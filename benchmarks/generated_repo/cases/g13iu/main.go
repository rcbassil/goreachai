package main

import (
	"github.com/microcosm-cc/bluemonday"
)

func CaseG13iU_Entry() {
	var v interface{} = 42
	if _, ok := v.(string); ok {
		_ = bluemonday.UGCPolicy()
	}
}

func main() { CaseG13iU_Entry() }
