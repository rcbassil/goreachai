package main

import (
	"gopkg.in/yaml.v2"
	"os"
)

func CaseG14eR_Entry() {
	if len(os.Args) > 0 {
		_ = yaml.Unmarshal([]byte("a: 1"), new(interface{}))
	}
}

func main() { CaseG14eR_Entry() }
