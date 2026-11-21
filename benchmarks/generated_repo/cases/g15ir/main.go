package main

import (
	"github.com/microcosm-cc/bluemonday"
	"os"
)

func CaseG15iR_Entry() {
	if os.Getenv("GOREACHAI_BENCH_G15iR") == "" {
		_ = bluemonday.UGCPolicy()
	}
}

func main() { CaseG15iR_Entry() }
