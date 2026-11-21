package main

import (
	"github.com/microcosm-cc/bluemonday"
)

func CaseG06iR_Entry() {
	handlers := map[string]func(){
		"a": func() {
			_ = bluemonday.UGCPolicy()
		},
		"b": func() {},
	}
	handlers["a"]()
}

func main() { CaseG06iR_Entry() }
