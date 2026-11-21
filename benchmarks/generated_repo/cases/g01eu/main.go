package main

import (
	"gopkg.in/yaml.v2"
)

const enabledG01eU = false

func CaseG01eU_Entry() {
	if enabledG01eU {
		_ = yaml.Unmarshal([]byte("a: 1"), new(interface{}))
	}
}

func main() { CaseG01eU_Entry() }
