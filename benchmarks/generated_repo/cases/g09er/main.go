package main

import (
	"gopkg.in/yaml.v2"
)

func CaseG09eR_Entry() {
	f := func() {
		_ = yaml.Unmarshal([]byte("a: 1"), new(interface{}))
	}
	// f is called as it was defined
	f()
}

func main() { CaseG09eR_Entry() }
