package main

import (
	"gopkg.in/yaml.v2"
)

const earlyG08eR = false

func CaseG08eR_Entry() {
	if earlyG08eR {
		return
	}
	defer func() {
		_ = recover()
		_ = yaml.Unmarshal([]byte("a: 1"), new(interface{}))
	}()
	panic("stop")
}

func main() { CaseG08eR_Entry() }
