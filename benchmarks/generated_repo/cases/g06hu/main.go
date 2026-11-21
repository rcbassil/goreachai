package main

import (
	"github.com/tidwall/gjson"
)

func CaseG06hU_Entry() {
	handlers := map[string]func(){
		"a": func() {
			_ = gjson.Get("{}", "a")
		},
		"b": func() {},
	}
	handlers["b"]()
}

func main() { CaseG06hU_Entry() }
