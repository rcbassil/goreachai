package main

import (
	"gopkg.in/yaml.v2"
)

func CaseG04eR_Entry() {
	for i := 0; i < 1; i++ {
		_ = yaml.Unmarshal([]byte("a: 1"), new(interface{}))
	}
}

func main() { CaseG04eR_Entry() }
