package main

import (
	"gopkg.in/yaml.v2"
)

func CaseG04eU_Entry() {
	for i := 0; i < 0; i++ {
		_ = yaml.Unmarshal([]byte("a: 1"), new(interface{}))
	}
}

func main() { CaseG04eU_Entry() }
