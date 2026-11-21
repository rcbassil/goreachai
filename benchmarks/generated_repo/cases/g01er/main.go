package main

import (
	"gopkg.in/yaml.v2"
)

const enabledG01eR = true

func CaseG01eR_Entry() {
	if enabledG01eR {
		_ = yaml.Unmarshal([]byte("a: 1"), new(interface{}))
	}
}

func main() { CaseG01eR_Entry() }
