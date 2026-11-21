package main

import (
	"gopkg.in/yaml.v2"
)

func limitG12eR() int { return 20 }

func CaseG12eR_Entry() {
	if limitG12eR() > 10 {
		_ = yaml.Unmarshal([]byte("a: 1"), new(interface{}))
	}
}

func main() { CaseG12eR_Entry() }
