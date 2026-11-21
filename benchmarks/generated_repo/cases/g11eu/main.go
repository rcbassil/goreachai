package main

import (
	"gopkg.in/yaml.v2"
)

var enabledG11eU bool

func init() { enabledG11eU = false }

func CaseG11eU_Entry() {
	if enabledG11eU {
		_ = yaml.Unmarshal([]byte("a: 1"), new(interface{}))
	}
}

func main() { CaseG11eU_Entry() }
