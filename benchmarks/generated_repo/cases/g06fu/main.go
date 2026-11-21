package main

import (
	"github.com/buger/jsonparser"
)

func CaseG06fU_Entry() {
	handlers := map[string]func(){
		"a": func() {
			_ = jsonparser.Delete([]byte(`{"a":1}`), "a")
		},
		"b": func() {},
	}
	handlers["b"]()
}

func main() { CaseG06fU_Entry() }
