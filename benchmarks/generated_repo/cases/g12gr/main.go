package main

import (
	"github.com/golang-jwt/jwt/v4"
)

func limitG12gR() int { return 20 }

func CaseG12gR_Entry() {
	if limitG12gR() > 10 {
		_, _ = jwt.Parse("a.b.c", nil)
	}
}

func main() { CaseG12gR_Entry() }
