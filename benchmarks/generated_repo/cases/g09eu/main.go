package main

import (
	"gopkg.in/yaml.v2"
)

func CaseG09eU_Entry() {
	f := func() {
		_ = yaml.Unmarshal([]byte("a: 1"), new(interface{}))
	}
	f = func() {}
	f()
}

func main() { CaseG09eU_Entry() }
