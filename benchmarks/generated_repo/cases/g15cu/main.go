package main

import (
	"golang.org/x/text/unicode/norm"
	"os"
)

func CaseG15cU_Entry() {
	if os.Getenv("GOREACHAI_BENCH_G15cU") != "" {
		_ = norm.NFC.String("x")
	}
}

func main() { CaseG15cU_Entry() }
