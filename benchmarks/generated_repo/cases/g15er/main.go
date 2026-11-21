package main

import (
	"gopkg.in/yaml.v2"
	"os"
)

func CaseG15eR_Entry() {
	if os.Getenv("GOREACHAI_BENCH_G15eR") == "" {
		_ = yaml.Unmarshal([]byte("a: 1"), new(interface{}))
	}
}

func main() { CaseG15eR_Entry() }
