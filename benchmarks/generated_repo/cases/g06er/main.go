package main

import (
	"gopkg.in/yaml.v2"
)

func CaseG06eR_Entry() {
	handlers := map[string]func(){
		"a": func() {
			_ = yaml.Unmarshal([]byte("a: 1"), new(interface{}))
		},
		"b": func() {},
	}
	handlers["a"]()
}

func main() { CaseG06eR_Entry() }
