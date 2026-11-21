package main

import (
	"gopkg.in/yaml.v2"
)

func CaseG02eR_Entry(mode string) {
	if mode == "skip" {
		return
	}
	_ = yaml.Unmarshal([]byte("a: 1"), new(interface{}))
}

func main() { CaseG02eR_Entry("run") }
