package main

import (
	"golang.org/x/text/unicode/norm"
	"os"
)

func CaseG15cR_Entry() {
	if os.Getenv("GOREACHAI_BENCH_G15cR") == "" {
		_ = norm.NFC.String("x")
	}
}

func main() { CaseG15cR_Entry() }
