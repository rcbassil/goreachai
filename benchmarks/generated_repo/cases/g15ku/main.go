package main

import (
	"golang.org/x/net/idna"
	"os"
)

func CaseG15kU_Entry() {
	if os.Getenv("GOREACHAI_BENCH_G15kU") != "" {
		_, _ = idna.ToASCII("example.com")
	}
}

func main() { CaseG15kU_Entry() }
