package main

import (
	"gopkg.in/yaml.v2"
	"os"
)

func CaseG15eU_Entry() {
	if os.Getenv("GOREACHAI_BENCH_G15eU") != "" {
		_ = yaml.Unmarshal([]byte("a: 1"), new(interface{}))
	}
}

func main() { CaseG15eU_Entry() }
