package main

import (
	"gopkg.in/yaml.v2"
)

func CaseG06eU_Entry() {
	handlers := map[string]func(){
		"a": func() {
			_ = yaml.Unmarshal([]byte("a: 1"), new(interface{}))
		},
		"b": func() {},
	}
	handlers["b"]()
}

func main() { CaseG06eU_Entry() }
