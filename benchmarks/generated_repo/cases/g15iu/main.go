package main

import (
	"github.com/microcosm-cc/bluemonday"
	"os"
)

func CaseG15iU_Entry() {
	if os.Getenv("GOREACHAI_BENCH_G15iU") != "" {
		_ = bluemonday.UGCPolicy()
	}
}

func main() { CaseG15iU_Entry() }
