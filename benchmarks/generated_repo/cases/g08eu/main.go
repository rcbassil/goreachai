package main

import (
	"gopkg.in/yaml.v2"
)

const earlyG08eU = true

func CaseG08eU_Entry() {
	if earlyG08eU {
		return
	}
	defer func() {
		_ = recover()
		_ = yaml.Unmarshal([]byte("a: 1"), new(interface{}))
	}()
	panic("stop")
}

func main() { CaseG08eU_Entry() }
