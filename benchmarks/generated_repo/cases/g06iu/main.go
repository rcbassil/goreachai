package main

import (
	"github.com/microcosm-cc/bluemonday"
)

func CaseG06iU_Entry() {
	handlers := map[string]func(){
		"a": func() {
			_ = bluemonday.UGCPolicy()
		},
		"b": func() {},
	}
	handlers["b"]()
}

func main() { CaseG06iU_Entry() }
