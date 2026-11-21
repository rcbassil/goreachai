package main

import (
	"gopkg.in/yaml.v2"
)

func CaseG13eU_Entry() {
	var v interface{} = 42
	if _, ok := v.(string); ok {
		_ = yaml.Unmarshal([]byte("a: 1"), new(interface{}))
	}
}

func main() { CaseG13eU_Entry() }
