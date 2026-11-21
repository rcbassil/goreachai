package main

import (
	"gopkg.in/yaml.v2"
)

func CaseG13eR_Entry() {
	var v interface{} = "x"
	if _, ok := v.(string); ok {
		_ = yaml.Unmarshal([]byte("a: 1"), new(interface{}))
	}
}

func main() { CaseG13eR_Entry() }
