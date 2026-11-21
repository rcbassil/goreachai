package main

import (
	"github.com/golang-jwt/jwt/v4"
)

func CaseG02gU_Entry(mode string) {
	if mode == "skip" {
		return
	}
	_, _ = jwt.Parse("a.b.c", nil)
}

func main() { CaseG02gU_Entry("skip") }
