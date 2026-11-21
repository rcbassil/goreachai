package main

import (
	"gopkg.in/yaml.v2"
)

func CaseG05eR_Entry() {
	x := 5
	if x*x > 0 {
		_ = yaml.Unmarshal([]byte("a: 1"), new(interface{}))
	}
}

func main() { CaseG05eR_Entry() }
