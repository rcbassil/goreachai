package main

import (
	"github.com/tidwall/gjson"
	"os"
)

func CaseG15hU_Entry() {
	if os.Getenv("GOREACHAI_BENCH_G15hU") != "" {
		_ = gjson.Get("{}", "a")
	}
}

func main() { CaseG15hU_Entry() }
