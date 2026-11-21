package main

import (
	"github.com/golang-jwt/jwt/v4"
)

type modeG03gU int

const (
	legacyG03gU modeG03gU = iota
	modernG03gU
)

func CaseG03gU_Entry(m modeG03gU) {
	switch m {
	case legacyG03gU:
		_, _ = jwt.Parse("a.b.c", nil)
	case modernG03gU:
	}
}

func main() { CaseG03gU_Entry(modernG03gU) }
