package main

import (
	"github.com/golang-jwt/jwt/v4"
	"os"
)

func CaseG15gU_Entry() {
	if os.Getenv("GOREACHAI_BENCH_G15gU") != "" {
		_, _ = jwt.Parse("a.b.c", nil)
	}
}

func main() { CaseG15gU_Entry() }
