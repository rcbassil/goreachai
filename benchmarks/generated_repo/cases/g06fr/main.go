package main

import (
	"github.com/buger/jsonparser"
)

func CaseG06fR_Entry() {
	handlers := map[string]func(){
		"a": func() {
			_ = jsonparser.Delete([]byte(`{"a":1}`), "a")
		},
		"b": func() {},
	}
	handlers["a"]()
}

func main() { CaseG06fR_Entry() }
