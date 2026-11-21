package main

import (
	jose "github.com/go-jose/go-jose/v3"
	"os"
)

func CaseG15jR_Entry() {
	if os.Getenv("GOREACHAI_BENCH_G15jR") == "" {
		_, _ = jose.ParseSigned("a.b.c")
	}
}

func main() { CaseG15jR_Entry() }
