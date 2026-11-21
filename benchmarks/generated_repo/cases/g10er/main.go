package main

import (
	"gopkg.in/yaml.v2"
)

func CaseG10eR_Entry() {
	table := []func(){
		func() {},
		func() {
			_ = yaml.Unmarshal([]byte("a: 1"), new(interface{}))
		},
	}
	table[1]()
}

func main() { CaseG10eR_Entry() }
