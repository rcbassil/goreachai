package main

import (
	"gopkg.in/yaml.v2"
	"os"
)

func CaseG14eU_Entry() {
	if len(os.Args) > 5 {
		_ = yaml.Unmarshal([]byte("a: 1"), new(interface{}))
	}
}

func main() { CaseG14eU_Entry() }
