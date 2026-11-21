package main

import (
	jose "github.com/go-jose/go-jose/v3"
	"os"
)

func CaseG15jU_Entry() {
	if os.Getenv("GOREACHAI_BENCH_G15jU") != "" {
		_, _ = jose.ParseSigned("a.b.c")
	}
}

func main() { CaseG15jU_Entry() }
