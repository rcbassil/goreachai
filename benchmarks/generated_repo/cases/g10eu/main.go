package main

import (
	"gopkg.in/yaml.v2"
)

func CaseG10eU_Entry() {
	table := []func(){
		func() {},
		func() {
			_ = yaml.Unmarshal([]byte("a: 1"), new(interface{}))
		},
	}
	table[0]()
}

func main() { CaseG10eU_Entry() }
