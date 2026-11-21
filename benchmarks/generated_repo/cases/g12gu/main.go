package main

import (
	"github.com/golang-jwt/jwt/v4"
)

func limitG12gU() int { return 5 }

func CaseG12gU_Entry() {
	if limitG12gU() > 10 {
		_, _ = jwt.Parse("a.b.c", nil)
	}
}

func main() { CaseG12gU_Entry() }
