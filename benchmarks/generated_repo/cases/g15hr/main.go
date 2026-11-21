package main

import (
	"github.com/tidwall/gjson"
	"os"
)

func CaseG15hR_Entry() {
	if os.Getenv("GOREACHAI_BENCH_G15hR") == "" {
		_ = gjson.Get("{}", "a")
	}
}

func main() { CaseG15hR_Entry() }
