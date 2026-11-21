package main

import (
	"gopkg.in/yaml.v2"
)

func limitG12eU() int { return 5 }

func CaseG12eU_Entry() {
	if limitG12eU() > 10 {
		_ = yaml.Unmarshal([]byte("a: 1"), new(interface{}))
	}
}

func main() { CaseG12eU_Entry() }
