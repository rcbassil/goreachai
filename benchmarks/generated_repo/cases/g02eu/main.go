package main

import (
	"gopkg.in/yaml.v2"
)

func CaseG02eU_Entry(mode string) {
	if mode == "skip" {
		return
	}
	_ = yaml.Unmarshal([]byte("a: 1"), new(interface{}))
}

func main() { CaseG02eU_Entry("skip") }
