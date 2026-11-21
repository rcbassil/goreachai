package main

import (
	"gopkg.in/yaml.v2"
)

var enabledG11eR bool

func init() { enabledG11eR = true }

func CaseG11eR_Entry() {
	if enabledG11eR {
		_ = yaml.Unmarshal([]byte("a: 1"), new(interface{}))
	}
}

func main() { CaseG11eR_Entry() }
