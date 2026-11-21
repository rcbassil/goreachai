package main

import (
	"golang.org/x/net/idna"
	"os"
)

func CaseG15kR_Entry() {
	if os.Getenv("GOREACHAI_BENCH_G15kR") == "" {
		_, _ = idna.ToASCII("example.com")
	}
}

func main() { CaseG15kR_Entry() }
