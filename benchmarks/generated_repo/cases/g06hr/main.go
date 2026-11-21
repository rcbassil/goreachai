package main

import (
	"github.com/tidwall/gjson"
)

func CaseG06hR_Entry() {
	handlers := map[string]func(){
		"a": func() {
			_ = gjson.Get("{}", "a")
		},
		"b": func() {},
	}
	handlers["a"]()
}

func main() { CaseG06hR_Entry() }
