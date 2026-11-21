package main

import (
	"github.com/microcosm-cc/bluemonday"
)

func CaseG13iR_Entry() {
	var v interface{} = "x"
	if _, ok := v.(string); ok {
		_ = bluemonday.UGCPolicy()
	}
}

func main() { CaseG13iR_Entry() }
